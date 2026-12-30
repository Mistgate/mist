package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Two sessions of one signed device over HTTPS lose their common path. Each
// recovers its own streams on the other one.
func TestPoolRecoversEverySession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	addr, _, accepted := streamEchoServer(t, deadline)
	exit := session.NewServer(session.ServerConfig{Dial: func(ctx context.Context, _, network, target string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, target)
	}})
	defer exit.Close()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var down atomic.Bool
	handler := pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == "device-1" }, exit.Serve)
	var helloA, helloB atomic.Int32
	a := pathServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, r)
	}), &helloA)
	b := pathServer(t, handler, &helloB)
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}}
	defer hc.CloseIdleConnections()
	const limit = 3
	events := make(chan session.PathSwitch, 8)
	first, err := NewDeviceClientWithOptions(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"},
		pipe.Device{ID: "device-1", PrivateKey: key}, hc, session.Options{MaxStreams: limit, OnEvent: func(ev session.PathSwitch) { events <- ev }})
	if err != nil {
		t.Fatal(err)
	}
	pool := session.NewPool(first)
	defer pool.Close()
	var conns []net.Conn
	echo := func(round int) {
		t.Helper()
		for i, conn := range conns {
			want, got := streamPayload(i, round, 4096), make([]byte, 4096)
			if _, err := conn.Write(want); err != nil {
				t.Fatalf("stream %d: %v", i, err)
			}
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("stream %d: %v", i, err)
			}
		}
	}
	for i := range 2 * limit {
		if i == limit && helloA.Load() != 1 {
			t.Fatalf("%d connections before the first session was full", helloA.Load())
		}
		conn, err := pool.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatalf("stream %d: %v", i, err)
		}
		conn.SetDeadline(deadline)
		conns = append(conns, conn)
	}
	echo(1)
	down.Store(true)
	a.CloseClientConnections()
	echo(2)
	select {
	case <-events:
	case <-ctx.Done():
		t.Fatal("no event from the first session")
	}
	all := pool.Sessions()
	if len(all) != 2 || accepted.Load() != 2*limit {
		t.Fatalf("%d sessions, %d connections to the origin", len(all), accepted.Load())
	}
	for i, s := range all {
		if s.Streams != limit || s.Epoch < 2 || s.Path != b.Listener.Addr().String() || !s.DeviceAuthenticated || !s.ProtectedResume {
			t.Fatalf("session %d: %+v", i, s)
		}
	}
	pool.Close()
	if n := len(events); n != 0 {
		t.Fatalf("%d events from the extra session", n)
	}
}
