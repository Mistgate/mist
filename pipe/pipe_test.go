package pipe

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const key = "test\x00credential/\r\n"

func authorize(k string) (string, bool) { return "device-1", k == key }

func endpoint(t *testing.T, h http.Handler) (*httptest.Server, context.Context) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	return srv, ctx
}

func open(t *testing.T, srv *httptest.Server, ctx context.Context) io.ReadWriteCloser {
	t.Helper()
	stream, err := Dial(ctx, srv.Client(), srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	return stream
}

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("blocked stream")
		panic("unreachable")
	}
}

func TestDuplexAndBinding(t *testing.T) {
	type handshake struct{ addr, id, binding string }
	connections := make(chan handshake, 2)
	type peerKey struct{}
	inner := Handler(authorize, func(ctx context.Context, id string, rw io.ReadWriteCloser) {
		binding, err := ChannelBinding(rw)
		if err != nil {
			t.Error(err)
			return
		}
		connections <- handshake{ctx.Value(peerKey{}).(string), id, string(binding)}
		if _, err := io.WriteString(rw, "ready"); err != nil {
			return
		}
		io.Copy(rw, rw)
	})
	srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request transport or authorization header")
		}
		inner.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, r.RemoteAddr)))
	}))
	var prev handshake
	for range 2 {
		rw := open(t, srv, ctx)
		conn := await(t, connections)
		binding, err := ChannelBinding(rw)
		if err != nil || conn.id != "device-1" || len(binding) != 32 || string(binding) != conn.binding {
			t.Fatal("principal or TLS exporter mismatch")
		}
		if prev.addr != "" && (prev.addr != conn.addr || prev.binding == conn.binding) {
			t.Fatal("expected unique stream binding on same TCP connection")
		}
		prev = conn
		binding[0] ^= 1
		if second, _ := ChannelBinding(rw); string(second) != conn.binding {
			t.Fatal("exporter unexpectedly mutable")
		}
		var greeting [5]byte
		if _, err := io.ReadFull(rw, greeting[:]); err != nil || string(greeting[:]) != "ready" {
			t.Fatalf("server-first bytes: %v", err)
		}
		payload := bytes.Repeat([]byte{0, 7, 255, 1}, 1<<19)
		writeDone := make(chan error, 1)
		go func() { _, err := rw.Write(payload); writeDone <- err }()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(rw, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("corrupted duplex transfer: %v", err)
		}
		if err := await(t, writeDone); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ChannelBinding(nil); !errors.Is(err, ErrProtocol) {
		t.Fatal("accepted non-pipe stream")
	}
}

func TestConcurrentStreams(t *testing.T) {
	srv, ctx := endpoint(t, Handler(authorize, func(ctx context.Context, id string, rw io.ReadWriteCloser) {
		io.Copy(rw, rw)
	}))
	// Force reuse and multiplexing rather than one new connection per goroutine.
	first := open(t, srv, ctx)
	defer first.Close()
	const workers = 12
	done := make(chan error, workers)
	for id := range workers {
		go func() {
			rw, err := Dial(ctx, srv.Client(), srv.URL, key)
			if err != nil {
				done <- err
				return
			}
			defer rw.Close()
			want := bytes.Repeat([]byte{byte(id)}, 65536)
			if _, err = rw.Write(want); err != nil {
				done <- err
				return
			}
			got := make([]byte, len(want))
			if _, err = io.ReadFull(rw, got); err == nil && !bytes.Equal(got, want) {
				err = fmt.Errorf("wrong stream %d", id)
			}
			done <- err
		}()
	}
	for range workers {
		if err := await(t, done); err != nil {
			t.Fatal(err)
		}
	}
}

func TestInvalidCredential(t *testing.T) {
	var calls atomic.Int32
	srv, ctx := endpoint(t, Handler(func(k string) (string, bool) {
		calls.Add(1)
		return "", k == "empty-principal"
	}, func(context.Context, string, io.ReadWriteCloser) {
		t.Error("unauthorized stream accepted")
	}))
	for _, bad := range []string{"", strings.Repeat("x", credentialLimit+1), "unknown-key", "empty-principal"} {
		_, err := Dial(ctx, srv.Client(), srv.URL, bad)
		if !errors.Is(err, ErrUnauthorized) || (bad != "" && strings.Contains(err.Error(), bad)) {
			t.Fatalf("invalid credential handling: %v", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("invalid lengths reached callback: %d", calls.Load())
	}
	for _, header := range []string{"\x00\x00", "\x10\x01", "\x00\x04sh", "\x00"} {
		if _, err := legacyAuthenticator(func(string) (string, bool) { t.Error("malformed length"); return "ok", true }, nil).authenticate(t.Context(), strings.NewReader(header)); err == nil {
			t.Fatal("malformed credential accepted")
		}
	}
}

func TestNoFallbackOrRedirect(t *testing.T) {
	var hits atomic.Int32
	srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		if r.URL.Path == "/wrong" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			return
		}
		hits.Add(1)
	}))
	for _, url := range []string{srv.URL + "/redirect", srv.URL + "/wrong", strings.Replace(srv.URL, "https", "http", 1), strings.Replace(srv.URL, "//", "//username:pass@", 1)} {
		_, err := Dial(ctx, srv.Client(), url, key)
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("expected protocol refusal: %v", err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("redirect followed or invalid URL contacted")
	}
	h1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if payload, _ := io.ReadAll(r.Body); len(payload) != 0 {
			t.Error("credential sent on HTTP/1")
		}
	}))
	t.Cleanup(h1.Close)
	if _, err := Dial(ctx, h1.Client(), h1.URL, key); !errors.Is(err, ErrProtocol) {
		t.Fatalf("HTTP/1: %v", err)
	}
}

func TestUnverifiedTLSRejectedBeforeCredential(t *testing.T) {
	var calls atomic.Int32
	srv, ctx := endpoint(t, Handler(func(string) (string, bool) {
		calls.Add(1)
		return "device", true
	}, func(context.Context, string, io.ReadWriteCloser) { t.Error("accepted unverified peer") }))
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test only: malicious/incorrect client configuration
	tr.ForceAttemptHTTP2 = true
	defer tr.CloseIdleConnections()
	if _, err := Dial(ctx, &http.Client{Transport: tr}, srv.URL, key); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unverified TLS: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("credential sent before chain verification")
	}
}

func TestMalformedServerAck(t *testing.T) {
	for _, response := range []string{"\x02", "\x01short"} {
		srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", mediaType)
			w.(http.Flusher).Flush()
			if _, err := legacyAuthenticator(authorize, nil).authenticate(r.Context(), r.Body); err != nil {
				t.Error("missing valid credential")
				return
			}
			io.WriteString(w, response)
		}))
		if _, err := Dial(ctx, srv.Client(), srv.URL, key); err == nil {
			t.Fatal("invalid acknowledgement accepted")
		}
	}
}

func TestCancelWhileAwaitingAuthentication(t *testing.T) {
	started := make(chan struct{})
	exited := make(chan struct{})
	srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(exited)
		w.Header().Set("Content-Type", mediaType)
		w.(http.Flusher).Flush()
		if _, err := legacyAuthenticator(authorize, nil).authenticate(r.Context(), r.Body); err != nil {
			t.Error("missing valid credential")
			return
		}
		close(started)
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
			t.Error("peer did not cancel handshake")
		}
	}))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := Dial(ctx, srv.Client(), srv.URL, key); done <- err }()
	await(t, started)
	cancel()
	if err := await(t, done); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled handshake: %v", err)
	}
	await(t, exited)
}

func TestClientCloseAndCancel(t *testing.T) {
	for _, action := range []string{"close", "cancel"} {
		t.Run(action, func(t *testing.T) {
			exited := make(chan struct{})
			srv, ctx := endpoint(t, Handler(authorize, func(ctx context.Context, id string, rw io.ReadWriteCloser) {
				defer close(exited)
				select {
				case <-ctx.Done():
				case <-time.After(4 * time.Second):
					t.Error("server did not observe cancellation")
				}
			}))
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			rw := open(t, srv, ctx)
			read, write := make(chan error, 1), make(chan error, 1)
			go func() { _, err := rw.Read(make([]byte, 1)); read <- err }()
			go func() { _, err := rw.Write(make([]byte, 8<<20)); write <- err }()
			if action == "close" {
				rw.Close()
			} else {
				cancel()
			}
			if await(t, read) == nil || await(t, write) == nil {
				t.Fatal("I/O did not abort")
			}
			await(t, exited)
			if err := rw.Close(); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestServerCloseInterruptsIO(t *testing.T) {
	peer := make(chan io.ReadWriteCloser, 1)
	stopped := make(chan struct{})
	srv, ctx := endpoint(t, Handler(authorize, func(ctx context.Context, id string, rw io.ReadWriteCloser) {
		defer close(stopped)
		peer <- rw
		<-ctx.Done()
	}))
	client := open(t, srv, ctx)
	defer client.Close()
	rw := await(t, peer)
	read, write := make(chan error, 1), make(chan error, 1)
	go func() { _, err := rw.Read(make([]byte, 1)); read <- err }()
	go func() { _, err := rw.Write(make([]byte, 16<<20)); write <- err }()
	// Prove the write is in progress, then stop returning flow-control credit.
	if _, err := io.ReadFull(client, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	rw.Close()
	if await(t, read) == nil || await(t, write) == nil {
		t.Fatal("I/O did not abort")
	}
	await(t, stopped)
	if _, err := rw.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("write after ServeHTTP returned")
	}
}
