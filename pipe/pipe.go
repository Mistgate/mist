// Package pipe carries a bidirectional Mist byte stream in one HTTPS request.
// The TLS endpoint owns authentication. A stream is one path, not a session.
package pipe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"
)

const (
	mediaType       = "application/vnd.mist.pipe.v1"
	credentialLimit = 4096
	handshakeBudget = 10 * time.Second
	exporterLabel   = "EXPORTER-Mist-pipe-v1"
	bindingSize     = 32
)

var (
	ErrUnauthorized = errors.New("mist pipe: credential rejected")
	ErrProtocol     = errors.New("mist pipe: incompatible transport or handshake")
)

func secure(cs *tls.ConnectionState) bool {
	return cs != nil && cs.Version >= tls.VersionTLS13 && cs.NegotiatedProtocol == "h2"
}

// Dial opens an authenticated stream to an HTTPS endpoint. The caller must
// close the stream. Canceling ctx also aborts it, including outstanding I/O.
// A nil hc uses http.DefaultClient. Use a transport with HTTP/2 enabled.
func Dial(parent context.Context, hc *http.Client, url string, credential string) (io.ReadWriteCloser, error) {
	if len(credential) == 0 || len(credential) > credentialLimit {
		return nil, ErrUnauthorized
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	client := *hc
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ctx, cancel := context.WithCancelCause(parent)
	timer := time.AfterFunc(handshakeBudget, func() { cancel(context.DeadlineExceeded) })
	defer timer.Stop()
	body, sender := io.Pipe()
	var s *stream
	var connected bool
	defer func() {
		if connected {
			return
		}
		if s != nil {
			s.Close()
			return
		}
		cancel(context.Canceled)
		sender.Close()
		body.Close()
	}()

	// Refuse HTTP/1 before a server waiting for the request body can deadlock
	// with our client waiting for the response headers.
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c, ok := info.Conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
				state := c.ConnectionState()
				if !secure(&state) {
					cancel(ErrProtocol)
				}
			}
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, url, body)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil || req.URL.Fragment != "" {
		return nil, ErrProtocol
	}
	req.Header.Set("Content-Type", mediaType)
	req.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(req)
	if err != nil {
		return nil, failure(ctx, err)
	}
	// Once response headers arrive, the transport may be waiting in a read
	// on our open request body. Cancel both halves even during authentication.
	s = &stream{
		ctx: ctx, cancel: func() { cancel(context.Canceled) },
		reader: response.Body, writer: sender,
	}
	context.AfterFunc(ctx, func() { s.Close() })
	if response.ProtoMajor != 2 || !secure(response.TLS) || len(response.TLS.VerifiedChains) == 0 ||
		response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != mediaType ||
		response.Header.Get("Content-Encoding") != "" || response.Uncompressed {
		return nil, ErrProtocol
	}

	// No credentials are sent until the verified TLS peer has accepted the
	// stream protocol. Keep credentials out of HTTP headers and access logs.
	msg := make([]byte, 2+len(credential))
	binary.BigEndian.PutUint16(msg, uint16(len(credential)))
	copy(msg[2:], credential)
	if _, err := sender.Write(msg); err != nil {
		return nil, failure(ctx, err)
	}
	var status [1]byte
	if _, err := io.ReadFull(response.Body, status[:]); err != nil {
		return nil, failure(ctx, err)
	}
	if status[0] == 0 {
		return nil, ErrUnauthorized
	}
	if status[0] != 1 {
		return nil, ErrProtocol
	}
	var nonce [bindingSize]byte
	if _, err := io.ReadFull(response.Body, nonce[:]); err != nil {
		return nil, failure(ctx, err)
	}
	binding, err := response.TLS.ExportKeyingMaterial(exporterLabel, nonce[:], bindingSize)
	if err != nil {
		return nil, ErrProtocol
	}
	if !timer.Stop() {
		return nil, failure(ctx, context.DeadlineExceeded)
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	s.binding = binding
	connected = true
	return s, nil
}

func failure(ctx context.Context, err error) error {
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return err
}

// Handler accepts streams on a route chosen by the caller. authorize must
// validate the opaque credential and return a nonempty stable device ID.
// serve owns the stream until its return. Both callbacks may run concurrently
// for multiple requests. Use the original ResponseWriter, or a transparent
// wrapper exposing Unwrap. The endpoint must terminate TLS itself.
func Handler(authorize func(string) (string, bool), serve func(context.Context, string, io.ReadWriteCloser)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if authorize == nil || serve == nil || req.ProtoMajor != 2 || !secure(req.TLS) ||
			req.Method != http.MethodPost || req.Header.Get("Content-Type") != mediaType ||
			req.Header.Get("Content-Encoding") != "" || req.ContentLength >= 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctrl := http.NewResponseController(w)
		end := time.Now().Add(handshakeBudget)
		if ctrl.SetReadDeadline(end) != nil || ctrl.SetWriteDeadline(end) != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if ctrl.Flush() != nil {
			return
		}
		principal, ok := authenticate(req.Body, authorize)
		if !ok {
			w.Write([]byte{0})
			ctrl.Flush()
			return
		}
		var reply [1 + bindingSize]byte
		reply[0] = 1
		rand.Read(reply[1:])
		binding, err := req.TLS.ExportKeyingMaterial(exporterLabel, reply[1:], bindingSize)
		if err != nil {
			return
		}
		if _, err := w.Write(reply[:]); err != nil || ctrl.Flush() != nil {
			return
		}
		if ctrl.SetReadDeadline(time.Time{}) != nil || ctrl.SetWriteDeadline(time.Time{}) != nil {
			return
		}
		ctx, cancel := context.WithCancel(req.Context())
		s := &stream{ctx: ctx, cancel: cancel, reader: req.Body, writer: w, ctrl: ctrl, binding: binding}
		defer s.Close()
		stop := context.AfterFunc(req.Context(), func() { s.Close() })
		defer stop()
		serve(ctx, principal, s)
	})
}

func authenticate(body io.Reader, authorize func(string) (string, bool)) (string, bool) {
	var size [2]byte
	if _, err := io.ReadFull(body, size[:]); err != nil {
		return "", false
	}
	n := binary.BigEndian.Uint16(size[:])
	if n == 0 || n > credentialLimit {
		return "", false
	}
	key := make([]byte, n)
	if _, err := io.ReadFull(body, key); err != nil {
		return "", false
	}
	id, ok := authorize(string(key))
	return id, ok && id != ""
}

// ChannelBinding returns a fresh copy of the TLS exporter for this stream.
// Peer values match, while independent streams sharing one TLS connection
// use distinct random contexts. Do not send or log the returned secret.
func ChannelBinding(rwc io.ReadWriteCloser) ([]byte, error) {
	s, ok := rwc.(*stream)
	if !ok || s == nil {
		return nil, ErrProtocol
	}
	return append([]byte(nil), s.binding...), nil
}

type stream struct {
	ctx      context.Context
	cancel   context.CancelFunc
	reader   io.ReadCloser
	writer   io.Writer
	ctrl     *http.ResponseController // nil on the client
	binding  []byte
	rmu, wmu sync.Mutex
	once     sync.Once
}

func (s *stream) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if s.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	return s.reader.Read(p)
}

func (s *stream) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	n, err := s.writer.Write(p)
	if s.ctrl != nil && err == nil {
		err = s.ctrl.Flush()
	}
	return n, err
}

func (s *stream) Close() error {
	s.once.Do(func() {
		s.cancel()
		if s.ctrl == nil {
			s.writer.(*io.PipeWriter).Close()
		}
		s.reader.Close()
		if s.ctrl != nil {
			// Returning from ServeHTTP invalidates ResponseWriter. Interrupt a
			// pending flow-controlled write, then join outstanding I/O first.
			if !s.wmu.TryLock() {
				s.ctrl.SetWriteDeadline(time.Unix(1, 0))
				s.wmu.Lock()
			}
			s.wmu.Unlock()
			s.rmu.Lock()
			s.rmu.Unlock()
		}
	})
	return nil
}
