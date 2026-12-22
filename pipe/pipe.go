// Package pipe carries a bidirectional Mist byte stream in one HTTPS request.
// The TLS endpoint owns authentication. A stream is one path, not a session.
package pipe

import (
	"context"
	"crypto/ed25519"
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
	flowHeader      = "Mist-Flow"
	windowFlow      = "window-v1"
	settingsHeader  = "Mist-Settings"
	tlvSettings     = "tlv-v1"
	resumeHeader    = "Mist-Resume"
	resumeProof     = "proof-v1"
	credentialLimit = 4096
	handshakeBudget = 10 * time.Second
	// Server side, request to credential. Like the first frame in session.Serve
	// it bounds how long an unauthenticated stream holds an admission slot.
	authBudget    = 5 * time.Second
	exporterLabel = "EXPORTER-Mist-pipe-v1"
	bindingSize   = 32
)

var (
	ErrBusy         = errors.New("mist pipe: admission limit")
	ErrUnauthorized = errors.New("mist pipe: credential rejected")
	ErrProtocol     = errors.New("mist pipe: incompatible transport or handshake")
)

func secure(cs *tls.ConnectionState) bool {
	return cs != nil && cs.Version >= tls.VersionTLS13 && cs.NegotiatedProtocol == "h2"
}

// Unknown, repeated or comma-joined values cannot enable a capability.
func hasToken(h http.Header, name, token string) bool {
	fields := h.Values(name)
	return len(fields) == 1 && fields[0] == token
}

func echoToken(reply, offer http.Header, name, token string) bool {
	if !hasToken(offer, name, token) {
		reply.Del(name)
		return false
	}
	reply.Set(name, token)
	return true
}

// Dial opens an authenticated stream to an HTTPS endpoint. The caller must
// close the stream. Canceling ctx also aborts it, including outstanding I/O.
// A nil hc uses http.DefaultClient. Use a transport with HTTP/2 enabled.
func Dial(parent context.Context, hc *http.Client, url string, credential string) (io.ReadWriteCloser, error) {
	if len(credential) == 0 || len(credential) > credentialLimit {
		return nil, ErrUnauthorized
	}
	return dial(parent, hc, url, credential, nil)
}

func dial(parent context.Context, hc *http.Client, url string, credential string, device *Device) (io.ReadWriteCloser, error) {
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
	req.Header.Set(flowHeader, windowFlow)
	req.Header.Set(settingsHeader, tlvSettings)
	req.Header.Set(resumeHeader, resumeProof)
	if device != nil {
		req.Header.Set(authHeader, deviceAuth)
	}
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
	if response.ProtoMajor != 2 || !secure(response.TLS) || len(response.TLS.VerifiedChains) == 0 {
		return nil, ErrProtocol
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, ErrBusy
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != mediaType ||
		response.Header.Get("Content-Encoding") != "" || response.Uncompressed {
		return nil, ErrProtocol
	}

	// No credentials are sent until the verified TLS peer has accepted the
	// stream protocol. Keep credentials out of HTTP headers and access logs.
	s.window = hasToken(response.Header, flowHeader, windowFlow)
	s.settings = hasToken(response.Header, settingsHeader, tlvSettings)
	s.resume = s.settings && hasToken(response.Header, resumeHeader, resumeProof)
	s.device = device != nil
	var nonce [bindingSize]byte
	var msg []byte
	if device != nil {
		if !s.resume || !hasToken(response.Header, authHeader, deviceAuth) {
			return nil, ErrProtocol
		}
		msg, err = device.response(response.TLS, response.Body, nonce[:])
		if err != nil {
			return nil, failure(ctx, err)
		}
	} else {
		if len(response.Header.Values(authHeader)) != 0 {
			return nil, ErrProtocol
		}
		msg = binary.BigEndian.AppendUint16(nil, uint16(len(credential)))
		msg = append(msg, credential...)
	}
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
	if device == nil {
		if _, err := io.ReadFull(response.Body, nonce[:]); err != nil {
			return nil, failure(ctx, err)
		}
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
	return HandlerWithDevices(authorize, nil, serve)
}

// HandlerWithDevices accepts a public key lookup by stable device ID. The
// lookup must only accept an exact match to the stored ID. A successful
// lookup uses the signed ID as principal. To have the handler enforce exact
// matching and distinguish outages from denials, use HandlerWithAuth.
// For device-only routes pass nil as authorize. On mixed routes, enable
// legacy credentials only for permitted principals. The constraints on
// concurrency and TLS termination described by Handler apply here as well.
func HandlerWithDevices(authorize func(string) (string, bool), lookup func(string) (ed25519.PublicKey, bool), serve func(context.Context, string, io.ReadWriteCloser)) http.Handler {
	return (*Admission)(nil).HandlerWithDevices(authorize, lookup, serve)
}

// HandlerWithDevices shares this admission budget across all matching
// requests. The slot is released before serve takes over the live stream.
func (a *Admission) HandlerWithDevices(authorize func(string) (string, bool), lookup func(string) (ed25519.PublicKey, bool), serve func(context.Context, string, io.ReadWriteCloser)) http.Handler {
	return a.HandlerWithAuth(legacyAuthenticator(authorize, lookup), serve)
}

// HandlerWithAuth serves Mist paths with context-aware credential checks.
// As for Handler, the endpoint must terminate TLS itself. For a shared
// admission limit use (*Admission).HandlerWithAuth.
func HandlerWithAuth(auth Authenticator, serve func(context.Context, string, io.ReadWriteCloser)) http.Handler {
	return (*Admission)(nil).HandlerWithAuth(auth, serve)
}

// HandlerWithAuth holds one admission slot until authentication completes.
func (a *Admission) HandlerWithAuth(auth Authenticator, serve func(context.Context, string, io.ReadWriteCloser)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if serve == nil || req.ProtoMajor != 2 || !secure(req.TLS) ||
			req.Method != http.MethodPost || req.Header.Get("Content-Type") != mediaType ||
			req.Header.Get("Content-Encoding") != "" || req.ContentLength >= 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Only the absence of an auth field selects the legacy parser.
		device := len(req.Header.Values(authHeader)) != 0
		if !device && auth.Authorize == nil || device && (auth.Lookup == nil || !hasToken(req.Header, authHeader, deviceAuth)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var release func()
		if a != nil {
			var admitted bool
			release, admitted = a.acquire(req)
			if !admitted {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			defer release()
		}
		ctrl := http.NewResponseController(w)
		end := time.Now().Add(authBudget)
		if ctrl.SetReadDeadline(end) != nil || ctrl.SetWriteDeadline(end) != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Cache-Control", "no-store")
		window := echoToken(w.Header(), req.Header, flowHeader, windowFlow)
		settings := echoToken(w.Header(), req.Header, settingsHeader, tlvSettings)
		w.Header().Del(resumeHeader)
		resume := settings && echoToken(w.Header(), req.Header, resumeHeader, resumeProof)
		w.Header().Del(authHeader)
		if device {
			if !resume {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set(authHeader, deviceAuth)
		}
		// In device mode the challenge is sent with the initial response.
		// A legacy peer instead expects the nonce after authentication.
		var reply [1 + bindingSize]byte
		reply[0] = 1
		rand.Read(reply[1:])
		w.WriteHeader(http.StatusOK)
		if device {
			if _, err := w.Write(reply[:]); err != nil {
				return
			}
		}
		if ctrl.Flush() != nil {
			return
		}
		authCtx, cancelAuth := context.WithDeadline(req.Context(), end)
		var principal string
		var authErr error
		ack := reply[:]
		if device {
			principal, authErr = auth.authenticateDevice(req.WithContext(authCtx), reply[1:])
			ack = reply[:1]
		} else {
			principal, authErr = auth.authenticate(authCtx, req.Body)
		}
		// The read deadline can fire before the context timer. Compare the
		// clock too, or a late credential would get a final refusal.
		stopped := authCtx.Err() != nil || !time.Now().Before(end)
		cancelAuth()
		// The HTTP status and (for devices) the challenge are already on
		// the wire. EOF before the verdict is retryable even on v1 peers.
		if stopped || (authErr != nil && !errors.Is(authErr, ErrUnauthorized)) {
			return
		}
		if authErr != nil || principal == "" {
			w.Write([]byte{0})
			ctrl.Flush()
			return
		}
		binding, err := req.TLS.ExportKeyingMaterial(exporterLabel, reply[1:], bindingSize)
		if err != nil {
			return
		}
		if _, err := w.Write(ack); err != nil || ctrl.Flush() != nil {
			return
		}
		if ctrl.SetReadDeadline(time.Time{}) != nil || ctrl.SetWriteDeadline(time.Time{}) != nil {
			return
		}
		ctx, cancel := context.WithCancel(req.Context())
		s := &stream{
			ctx: ctx, cancel: cancel, reader: req.Body, writer: w, ctrl: ctrl,
			binding: binding, window: window, settings: settings, resume: resume, device: device,
		}
		defer s.Close()
		stop := context.AfterFunc(req.Context(), func() { s.Close() })
		defer stop()
		if release != nil {
			release()
		}
		serve(ctx, principal, s)
	})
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
	window   bool
	settings bool
	resume   bool
	device   bool
	rmu, wmu sync.Mutex
	once     sync.Once
}

// MistWindow reports whether this authenticated path negotiated window-v1.
func (s *stream) MistWindow() bool { return s.window }

// MistSettings reports whether this authenticated path negotiated tlv-v1.
func (s *stream) MistSettings() bool { return s.settings }

// MistDevice reports whether this path authenticated with a device signature.
func (s *stream) MistDevice() bool { return s.device }

// MistResumeBinding returns a private copy of the channel binding for
// proof-v1, or nil on a path without the extension. Never send or log it.
func (s *stream) MistResumeBinding() []byte {
	if !s.resume {
		return nil
	}
	return append([]byte(nil), s.binding...)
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
