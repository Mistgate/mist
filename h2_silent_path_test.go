package mist

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Keep the socket apparently writable while losing outbound encrypted bytes.
// The fault belongs to this particular connection, not the listener.
type silentConn struct {
	net.Conn
	muted   atomic.Bool
	dropped atomic.Int64
	onClose func()
}

func (c *silentConn) Write(p []byte) (int, error) {
	if c.muted.Load() {
		c.dropped.Add(int64(len(p)))
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *silentConn) Close() error {
	defer c.onClose()
	return c.Conn.Close()
}

func TestH2SilentPathReturn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var originDials, helloA, helloB, reused atomic.Int32
	exit := session.NewServer(session.ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
		originDials.Add(1)
		client, service := net.Pipe()
		go func() { defer service.Close(); io.Copy(service, service) }()
		return client, nil
	}})
	defer exit.Close()
	handler := pipe.Handler(func(key string) (string, bool) { return "device", key == "fixture" }, exit.Serve)
	a := pathServer(t, handler, &helloA)
	b := pathServer(t, handler, &helloB)
	addrA, addrB := a.Listener.Addr().String(), b.Listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	var firstA atomic.Pointer[silentConn]
	closed := make(chan struct{})
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(ctx, network, addr)
			if err == nil && addr == addrA {
				c := &silentConn{Conn: conn, onClose: sync.OnceFunc(func() { close(closed) })}
				if firstA.CompareAndSwap(nil, c) {
					return c, nil
				}
			}
			return conn, err
		},
	}}
	defer hc.CloseIdleConnections()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if info.Reused {
			reused.Add(1)
		}
	}})
	client, err := NewClient(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, "fixture", hc)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	stream, err := client.DialContext(ctx, "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	echo := func(payload, path string, epoch uint64) {
		t.Helper()
		if _, err := io.WriteString(stream, payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(stream, got); err != nil || string(got) != payload {
			t.Fatalf("echo %q: got %q, err=%v, stats=%+v", payload, got, err, client.Stats())
		}
		st := client.Stats()
		t.Logf("epoch=%d path=%s TLS A/B=%d/%d reused=%d origin dials=%d",
			st.Epoch, st.Path, helloA.Load(), helloB.Load(), reused.Load(), originDials.Load())
		if !st.Connected || st.Path != path || st.Epoch != epoch {
			t.Fatalf("want path=%s epoch=%d, got %+v", path, epoch, st)
		}
	}
	echo("first A", addrA, 1)
	old := firstA.Load()
	if old == nil {
		t.Fatal("configured dialer was not used for A")
	}
	old.muted.Store(true)
	echo("resumed via B", addrB, 2)
	// A fresh socket to A works. Reusing the first socket would silently
	// discard the next HTTP/2 POST and consume a whole opening attempt.
	b.CloseClientConnections()
	echo("fresh A", addrA, 3)
	if old.dropped.Load() == 0 || helloA.Load() != 2 || helloB.Load() != 1 || reused.Load() != 0 || originDials.Load() != 1 {
		t.Fatalf("dropped=%d TLS A/B=%d/%d reused=%d origin dials=%d",
			old.dropped.Load(), helloA.Load(), helloB.Load(), reused.Load(), originDials.Load())
	}
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("first A socket still open after failover")
	}
}
