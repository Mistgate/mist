package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// MIST_RC_OUTAGE=1 go test -timeout=90s -count=1 -v -run '^TestRCSharedOutage$' .
// Drop all TLS bytes on established A and stall new TCP dials to both entries.
// The only way out of the transient outage is a new signed connection via B.
func TestRCSharedOutage(t *testing.T) {
	if os.Getenv("MIST_RC_OUTAGE") != "1" {
		t.Skip("set MIST_RC_OUTAGE=1 for simultaneous loopback failures")
	}
	t.Run("BReturns", func(t *testing.T) { checkSharedOutage(t, true) })
	t.Run("BudgetExpires", func(t *testing.T) { checkSharedOutage(t, false) })
}

func checkSharedOutage(t *testing.T, recoverB bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	ttl, budget := 900*time.Millisecond, 1500*time.Millisecond
	if recoverB {
		ttl, budget = 10*time.Second, 8*time.Second
	}
	var dials, origins, blockedA, blockedB atomic.Int32
	var rx, tx atomic.Int64
	exit := session.NewServer(session.ServerConfig{
		ResumeTTL: ttl, Dial: func(_ context.Context, id, network, target string) (net.Conn, error) {
			if id != "outage" || network != "tcp" || target != "echo.test:443" || dials.Add(1) != 1 {
				return nil, session.ErrRefused
			}
			local, remote := net.Pipe()
			origins.Add(1)
			go func() { defer origins.Add(-1); defer remote.Close(); io.Copy(remote, remote) }()
			return local, nil
		}, Traffic: func(_ string, in, out int64) { rx.Add(in); tx.Add(out) },
	})
	defer exit.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == "outage" }, exit.Serve)
	var helloA, helloB atomic.Int32
	a, b := pathServer(t, handler, &helloA), pathServer(t, handler, &helloB)
	addrA, addrB := a.Listener.Addr().String(), b.Listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	gate := &f0Budget{mode: "both"}
	var fault, restored atomic.Bool
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(cx context.Context, network, addr string) (net.Conn, error) {
			if addr != addrA && addr != addrB {
				return nil, session.ErrRefused
			}
			if fault.Load() && (addr == addrA || !restored.Load()) {
				if addr == addrA {
					blockedA.Add(1)
				} else {
					blockedB.Add(1)
				}
				select {
				case <-cx.Done():
					return nil, cx.Err()
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			conn, err := new(net.Dialer).DialContext(cx, network, addr)
			if err != nil || addr == addrB {
				return conn, err
			}
			return &f0Socket{Conn: conn, gate: gate}, nil
		},
	}}
	defer hc.CloseIdleConnections()
	c, err := NewDeviceClientWithOptions(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"},
		pipe.Device{ID: "outage", PrivateKey: priv}, hc, session.Options{OpenTimeout: 500 * time.Millisecond, RetryBudget: budget, FailbackDelay: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stream, err := c.DialContext(ctx, "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	write := func(data []byte) {
		t.Helper()
		if n, err := stream.Write(data); n != len(data) || err != nil {
			t.Fatalf("write %d of %d: %v", n, len(data), err)
		}
	}
	read := func(want []byte) {
		t.Helper()
		got := make([]byte, len(want))
		if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("echo mismatch: %v, stats=%+v", err, c.Stats())
		}
	}
	pre := streamPayload(1, 1, 8192)
	write(pre)
	read(pre)
	// Delivery to the reader can precede the ACK reaching the exit.
	// Start the fault only after pre-outage traffic is fully accounted.
	for rx.Load() != int64(len(pre)) || tx.Load() != int64(len(pre)) {
		if ctx.Err() != nil {
			t.Fatal("baseline traffic not acknowledged")
		}
		time.Sleep(time.Millisecond)
	}
	if s := c.Stats(); s.Path != addrA || s.Epoch != 1 || !s.ProtectedResume || !s.DeviceAuthenticated || helloB.Load() != 0 {
		t.Fatalf("initial path: %+v", s)
	}
	fault.Store(true)
	gate.mu.Lock()
	gate.armed = true
	gate.mu.Unlock()
	start := time.Now()
	if recoverB {
		timer := time.AfterFunc(3*time.Second, func() { restored.Store(true) })
		defer timer.Stop()
	}
	queued := streamPayload(1, 2, 32768)
	write(queued)
	wantBytes := int64(len(pre))
	if recoverB {
		read(queued)
		marker := streamPayload(1, 3, 128)
		write(marker)
		read(marker)
		wantBytes += int64(len(queued) + len(marker))
		for rx.Load() != wantBytes || tx.Load() != wantBytes {
			if ctx.Err() != nil {
				t.Fatal("recovered traffic not acknowledged")
			}
			time.Sleep(time.Millisecond)
		}
		if s := c.Stats(); !restored.Load() || s.Path != addrB || !s.Connected || s.Resumes != 1 || s.Epoch != 2 || !s.ProtectedResume || !s.DeviceAuthenticated {
			t.Fatalf("recovery: %+v", s)
		}
		if err := stream.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		n, err := stream.Read(make([]byte, 1))
		if n != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) < budget || ctx.Err() != nil {
			t.Fatalf("read at expiry: n=%d err=%v stats=%+v", n, err, c.Stats())
		}
		select {
		case <-c.Done():
		case <-ctx.Done():
			t.Fatal("client still running")
		}
		if s := c.Stats(); s.Connected || s.Resumes != 0 || s.Buffered != 0 || s.Streams != 0 {
			t.Fatalf("expiry: %+v", s)
		}
		if _, err = c.DialContext(ctx, "tcp", "echo.test:443"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unexpected redial result: %v", err)
		}
	}
	elapsed := time.Since(start)
	c.Close()
	for len(exit.Counts()) != 0 || origins.Load() != 0 {
		if ctx.Err() != nil {
			t.Fatal("origin or session still open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	gate.mu.Lock()
	held := gate.held
	gate.mu.Unlock()
	if held[0] == 0 || blockedB.Load() == 0 || rx.Load() != wantBytes || tx.Load() != wantBytes || dials.Load() != 1 || exit.ResumeReuses() != 0 {
		t.Fatalf("fault or delivery: held=%v blockedB=%d bytes=%d/%d want=%d dials=%d reuses=%d", held, blockedB.Load(), rx.Load(), tx.Load(), wantBytes, dials.Load(), exit.ResumeReuses())
	}
	t.Logf("return_B=%t budget_ms=%d observed_ms=%d blocked_A=%d blocked_B=%d bytes_each=%d origins_after=%d sessions_after=%d resumes=%d", recoverB, budget.Milliseconds(), elapsed.Milliseconds(), blockedA.Load(), blockedB.Load(), wantBytes, origins.Load(), len(exit.Counts()), c.Stats().Resumes)
}
