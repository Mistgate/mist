package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// TestRCEndurance keeps a single device-authenticated TCP stream alive.
// The local server cancels only the active H2 path, after a write and before
// the matching echo is read. Each subsequent marker must cross the new path.
// MIST_ENDURANCE=2h go test -timeout=130m -count=1 -v -run '^TestRCEndurance$' .
func TestRCEndurance(t *testing.T) {
	raw := os.Getenv("MIST_ENDURANCE")
	if raw == "" {
		t.Skip("set MIST_ENDURANCE to a duration from 5s to 12h")
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration < 5*time.Second || duration > 12*time.Hour {
		t.Fatal("MIST_ENDURANCE must be between 5s and 12h")
	}
	ctx, cancel := context.WithTimeout(t.Context(), duration+time.Minute)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var dials, up, down, origins atomic.Int64
	var paths atomic.Int32
	srv := session.NewServer(session.ServerConfig{
		Dial: func(_ context.Context, id, network, address string) (net.Conn, error) {
			if id != "rc" || network != "tcp" || address != "echo.test:443" || dials.Add(1) != 1 {
				return nil, session.ErrRefused
			}
			in, out := net.Pipe()
			origins.Add(1)
			go func() { defer origins.Add(-1); defer out.Close(); io.Copy(out, out) }()
			return in, nil
		},
		Traffic: func(_ string, n, m int64) { up.Add(n); down.Add(m) },
	})
	defer srv.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	var urls []string
	var current [2]atomic.Pointer[context.CancelFunc]
	var attempts [2]atomic.Int32
	for i := range 2 {
		h := pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == "rc" }, func(c context.Context, id string, p io.ReadWriteCloser) {
			child, cut := context.WithCancel(c)
			defer cut()
			paths.Add(1)
			defer paths.Add(-1)
			current[i].Store(&cut)
			srv.Serve(child, id, p)
		})
		// Expiry is a separate failure scenario. Every new path must pass
		// normal certificate validation throughout this entire run.
		a := pathServerUntil(t, h, &attempts[i], deadline.Add(time.Minute))
		if !a.Certificate().NotAfter.After(deadline) {
			t.Fatal("test certificate does not cover the endurance run")
		}
		roots.AddCert(a.Certificate())
		urls = append(urls, a.URL+"/mist/v1")
	}
	hc := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	defer hc.CloseIdleConnections()
	c, err := NewDeviceClientWithOptions(ctx, urls, pipe.Device{ID: "rc", PrivateKey: priv}, hc, session.Options{FailbackDelay: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialContext(ctx, "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const block = 32 << 10
	data, echo := streamPayload(7, 3, block), make([]byte, block)
	sent, received := sha256.New(), sha256.New()
	var cuts, seq uint64
	var worst time.Duration
	checkpoint := func(phase string) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		t.Logf("phase=%s blocks=%d cuts=%d epoch=%d heap=%d inuse=%d goroutines=%d streams=%d paths=%d origins=%d", phase, seq, cuts, c.Stats().Epoch, m.HeapAlloc, m.HeapInuse, runtime.NumGoroutine(), c.Stats().Streams, paths.Load(), origins.Load())
	}
	waitFor := func(done func() bool) {
		t.Helper()
		until := time.Now().Add(15 * time.Second)
		for !done() {
			if ctx.Err() != nil || time.Now().After(until) {
				t.Fatalf("timeout at %d: %+v", seq, c.Stats())
			}
			time.Sleep(time.Millisecond)
		}
	}
	read := func() {
		t.Helper()
		if _, err := io.ReadFull(conn, echo); err != nil || !bytes.Equal(data, echo) {
			t.Fatalf("echo mismatch at %d: %v", seq, err)
		}
		received.Write(echo)
	}
	write := func() {
		t.Helper()
		seq++
		binary.BigEndian.PutUint64(data, seq)
		sent.Write(data)
		if n, err := conn.Write(data); err != nil || n != block {
			t.Fatalf("write %d: %d %v", seq, n, err)
		}
	}
	checkpoint("start")
	started := time.Now()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
		if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
			t.Fatal(err)
		}
		before := c.Stats()
		if before.Epoch != cuts+1 || !before.DeviceAuthenticated || !before.ProtectedResume || before.Streams != 1 || !before.Connected {
			t.Fatalf("unexpected state before cut %d: %+v", cuts, before)
		}
		write()
		if time.Since(started) >= time.Duration(cuts+1)*2*time.Second {
			i := int(cuts % 2)
			cut := current[i].Load()
			if cut == nil || "https://"+before.Path+"/mist/v1" != urls[i] {
				t.Fatalf("wrong path %d: %+v", i, before)
			}
			at := time.Now()
			(*cut)()
			waitFor(func() bool {
				select {
				case <-c.Done():
					_, err := c.DialContext(ctx, "tcp", "echo.test:443")
					t.Fatalf("client stopped at cut %d: %v, stats=%+v", cuts+1, err, c.Stats())
				default:
				}
				return c.Stats().Epoch != before.Epoch
			})
			cuts++
			after := c.Stats()
			if after.Epoch != cuts+1 || after.Resumes != cuts || after.Switches != cuts || !after.Connected || "https://"+after.Path+"/mist/v1" != urls[1-i] || after.Failbacks != 0 {
				t.Fatalf("unexpected recovery %d: %+v", cuts, after)
			}
			read()
			write()
			read()
			worst = max(worst, time.Since(at))
			if cuts%30 == 0 {
				checkpoint("active")
			}
		} else {
			read()
		}
		if time.Since(started) >= duration && cuts >= uint64(duration/(2*time.Second)) {
			break
		}
	}
	size := int64(seq) * block
	waitFor(func() bool { return down.Load() >= size })
	if !bytes.Equal(sent.Sum(nil), received.Sum(nil)) || dials.Load() != 1 || srv.ResumeReuses() != 0 || up.Load() != size || down.Load() != size {
		t.Fatalf("delivery or auth invariant at %d: %d/%d/%d dials=%d reuses=%d", seq, up.Load(), down.Load(), size, dials.Load(), srv.ResumeReuses())
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(func() bool { return c.Stats().Streams == 0 })
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(func() bool { return paths.Load() == 0 && origins.Load() == 0 && len(srv.Counts()) == 0 })
	checkpoint("closed")
	t.Logf("elapsed=%s cuts=%d resumes=%d dials=%d bytes_each=%d worst_cut_to_echo_ms=%.2f reuses=%d sha256=%x", time.Since(started), cuts, c.Stats().Resumes, dials.Load(), size, float64(worst)/float64(time.Millisecond), srv.ResumeReuses(), received.Sum(nil))
}
