package mist

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

func TestPathTransportSettings(t *testing.T) {
	template := &http.Transport{HTTP2: &http.HTTP2Config{
		SendPingTimeout: 43 * time.Second, PingTimeout: 8 * time.Second,
	}}
	a, b := pathTransport(template), pathTransport(template)
	if !a.DisableKeepAlives || a == b || a == template || a.HTTP2 == b.HTTP2 || a.HTTP2 == template.HTTP2 ||
		a.HTTP2.SendPingTimeout != 43*time.Second || a.HTTP2.PingTimeout != 8*time.Second {
		t.Fatal("path clone shared state or lost the caller's HTTP/2 policy")
	}
	if tr := pathTransport(&http.Transport{}); tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 || !tr.ForceAttemptHTTP2 {
		t.Fatal("missing HTTP/2 health check")
	}
	disabled := &http.Transport{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	if tr := pathTransport(disabled); tr.ForceAttemptHTTP2 || tr.TLSNextProto == nil {
		t.Fatal("explicit HTTP/2 opt-out lost")
	}
}

type opaqueTransport struct{ t *testing.T }

func (tr opaqueTransport) RoundTrip(*http.Request) (*http.Response, error) {
	tr.t.Error("an uncloneable transport must not be used or silently bypassed")
	return nil, pipe.ErrProtocol
}

func TestPathTransportValidation(t *testing.T) {
	urls := []string{"https://127.0.0.1:1/mist/v1"}
	hc := &http.Client{Transport: opaqueTransport{t}}
	if c, err := NewClient(t.Context(), urls, "fixture", hc); c != nil || !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("unsupported transport: %v", err)
	}
	// Empty credentials must fail locally before dialing, even with nil defaults.
	for _, hc := range []*http.Client{nil, {}} {
		if c, err := NewClient(t.Context(), urls, "", hc); c != nil || !errors.Is(err, pipe.ErrUnauthorized) {
			t.Fatalf("default transport: %v", err)
		}
	}
}

func TestCancelPathDial(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		DialContext: func(dial context.Context, _, _ string) (net.Conn, error) {
			// net/http decouples dial cancellation from the request so that
			// other callers could reuse the connection. Mist owns this pool.
			cancel()
			<-dial.Done()
			close(stopped)
			return nil, dial.Err()
		},
	}}
	if c, err := NewClient(ctx, []string{"https://127.0.0.1:1/mist/v1"}, "fixture", hc); c != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled path: %v", err)
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("transport retained a dial after cancellation")
	}
}

// Two Mist sessions can use the same URL and HTTP client as the rest of the
// application. None of the three should share a TCP failure or drain another
// user's pool on shutdown.
func TestH2IndependentSessions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	exit := session.NewServer(session.ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}})
	defer exit.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("/mist/v1", pipe.Handler(func(k string) (string, bool) { return "fixture", k == "token" }, exit.Serve))
	var hellos atomic.Int32
	s := pathServer(t, mux, &hellos)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		HTTP2:             &http.HTTP2Config{PingTimeout: 7 * time.Second},
	}
	hc := &http.Client{Transport: tr}
	defer hc.CloseIdleConnections()
	ordinaryGET := func() {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		r, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.ProtoMajor != 2 || r.StatusCode != http.StatusNoContent {
			t.Fatalf("unexpected GET: %s %s", r.Proto, r.Status)
		}
	}
	ordinaryGET()
	urls := []string{s.URL + "/mist/v1"}
	open := func() *session.Client {
		t.Helper()
		c, err := NewClient(ctx, urls, "token", hc)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := open()
	defer first.Close()
	second := open()
	defer second.Close()
	if n := hellos.Load(); n != 3 {
		t.Fatalf("caller + two Mist sessions made %d TLS connections, want 3", n)
	}
	conn, err := second.DialContext(ctx, "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	first.Close()
	if _, err := io.WriteString(conn, "ok"); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "ok" || second.Stats().Epoch != 1 {
		t.Fatalf("sibling disrupted: %q, err=%v, stats=%+v", reply, err, second.Stats())
	}
	second.Close()
	if c, err := NewClient(ctx, urls, "bad", hc); c != nil || !errors.Is(err, pipe.ErrUnauthorized) {
		t.Fatalf("expected credential rejection, got %v", err)
	}
	ordinaryGET()
	if n := hellos.Load(); n != 4 || tr.DisableKeepAlives || tr.HTTP2.SendPingTimeout != 0 || tr.HTTP2.PingTimeout != 7*time.Second {
		t.Fatalf("caller's pool or configuration changed: TLS connections=%d, HTTP2=%+v", n, tr.HTTP2)
	}
}
