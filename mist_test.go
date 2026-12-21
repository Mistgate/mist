package mist

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestH2ActiveDownload(t *testing.T) {
	checkH2(t, 16, 0)
}

// Keep the same stream live under paced, bidirectional load for five minutes.
func TestH2LongSession(t *testing.T) {
	if os.Getenv("MIST_LONG_SESSION") != "1" {
		t.Skip("set MIST_LONG_SESSION=1 for the five-minute transfer")
	}
	checkH2(t, 1200, 250*time.Millisecond)
}

func checkH2(t *testing.T, parts int, pace time.Duration) {
	t.Helper()
	budget := time.Duration(parts)*pace + 30*time.Second
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	var dials, up, down atomic.Int64
	svc := session.NewServer(session.ServerConfig{
		Dial: func(_ context.Context, id, network, addr string) (net.Conn, error) {
			if id != "device" || addr != "[::1]:8000" || network != "tcp" {
				return nil, session.ErrRefused
			}
			dials.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		}, Traffic: func(id string, u, d int64) { up.Add(u); down.Add(d) }})
	defer svc.Close()
	roots := x509.NewCertPool()
	var urls []string
	var current [2]atomic.Pointer[context.CancelFunc]
	for idx := range 2 {
		handler := pipe.Handler(func(key string) (string, bool) { return "device", key == "test-credential" }, func(ctx context.Context, id string, p io.ReadWriteCloser) {
			child, cut := context.WithCancel(ctx)
			defer cut()
			current[idx].Store(&cut)
			svc.Serve(child, id, p)
		})
		server := httptest.NewUnstartedServer(handler)
		server.EnableHTTP2 = true
		server.StartTLS()
		defer server.Close()
		roots.AddCert(server.Certificate())
		urls = append(urls, server.URL+"/mist/v1")
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}}
	defer hc.CloseIdleConnections()
	if bad, e := NewClient(ctx, urls, "invalid", hc); !errors.Is(e, pipe.ErrUnauthorized) {
		if bad != nil {
			bad.Close()
		}
		t.Fatal(e)
	}
	c, e := NewClient(ctx, urls, "test-credential", hc)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	stream, e := c.DialContext(ctx, "tcp", "[::1]:8000")
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(budget))
	const part = 256 << 10
	size := int64(parts * part)
	body := make([]byte, part)
	for i := range body {
		body[i] = byte(i*191 + (i >> 12))
	}
	type result struct {
		hash []byte
		err  error
	}
	started := time.Now()
	written := make(chan result, 1)
	go func() {
		h := sha256.New()
		for i := range parts {
			if pace > 0 {
				select {
				case <-ctx.Done():
					written <- result{nil, ctx.Err()}
					return
				case <-time.After(time.Until(started.Add(time.Duration(i+1) * pace))):
				}
			}
			binary.BigEndian.PutUint64(body, uint64(i))
			h.Write(body)
			if _, e := stream.Write(body); e != nil {
				written <- result{nil, e}
				return
			}
		}
		written <- result{h.Sum(nil), nil}
	}()
	got := make([]byte, part)
	h := sha256.New()
	cuts := 0
	for i := range parts {
		if _, e := io.ReadFull(stream, got); e != nil {
			t.Fatalf("part %d: %s (%+v)", i, e, c.Stats())
		}
		h.Write(got)
		if binary.BigEndian.Uint64(got) != uint64(i) {
			t.Fatalf("wrong sequence at %d", i)
		}
		cut := i < 10
		if pace > 0 {
			cut = (i+1)%100 == 0 && i+1 < parts
		}
		if cut {
			active := c.Stats()
			before := active.Epoch
			idx := 0
			if "https://"+active.Path+"/mist/v1" == urls[1] {
				idx = 1
			}
			(*current[idx].Load())()
			for c.Stats().Epoch == before {
				select {
				case <-ctx.Done():
					t.Fatalf("no recovery: %+v", c.Stats())
				case <-c.Done():
					t.Fatalf("terminated: %+v", c.Stats())
				case <-time.After(time.Millisecond):
				}
			}
			cuts++
			if pace > 0 {
				t.Logf("bytes_per_direction=%d cuts=%d epoch=%d", (i+1)*part, cuts, c.Stats().Epoch)
			}
		}
	}
	sent := <-written
	if sent.err != nil {
		t.Fatal(sent.err)
	}
	// The last Read queues a cumulative ACK. Let it reach the exit before
	// checking the downstream count or terminating the session.
	for end := time.Now().Add(2 * time.Second); down.Load() < size && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	stats := c.Stats()
	t.Logf("cuts=%d resumes=%d failbacks=%d", cuts, stats.Resumes, stats.Failbacks)
	if !bytes.Equal(sent.hash, h.Sum(nil)) || dials.Load() != 1 || stats.Epoch != uint64(cuts+1)+stats.Failbacks ||
		stats.Resumes != uint64(cuts)+stats.Failbacks || pace > 0 && stats.Failbacks == 0 || up.Load() != size || down.Load() != size {
		t.Fatalf("dials=%d up=%d down=%d %+v", dials.Load(), up.Load(), down.Load(), c.Stats())
	}
	t.Logf("elapsed=%s dials=%d up=%d down=%d epoch=%d sha256=%x", time.Since(started), dials.Load(), up.Load(), down.Load(), c.Stats().Epoch, h.Sum(nil))
	stream.Close()
	if svc.Kick("device") != 1 {
		t.Fatal("kick")
	}
	select {
	case <-c.Done():
	case <-ctx.Done():
		t.Fatal("kick failed")
	}
}

// http.Client.Timeout bounds a whole request. The path request carries the
// session, so a short timeout must not cut a live session.
func TestClientTimeoutDoesNotCutPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	svc := session.NewServer(session.ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}})
	defer svc.Close()
	server := httptest.NewUnstartedServer(pipe.Handler(func(key string) (string, bool) { return "device", key == "k" }, svc.Serve))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	hc := &http.Client{Timeout: 300 * time.Millisecond, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}}
	c, err := NewClient(ctx, []string{server.URL + "/mist/v1"}, "k", hc)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(time.Second)
	stream, err := c.DialContext(ctx, "tcp", "example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	got := make([]byte, 4)
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, got); err != nil || string(got) != "ping" {
		t.Fatal(got, err)
	}
	if st := c.Stats(); st.Epoch != 1 {
		t.Fatalf("path was cut: %+v", st)
	}
}
