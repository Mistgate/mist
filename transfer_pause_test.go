package mist

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// A pause delays encrypted bytes already in flight and new bytes alike.
// It never drops, reorders or duplicates data. Each direction has its own
// bounded queue, so the HTTP/2 writer can still submit probes during a pause.
type f3Radio struct {
	delay time.Duration // one way, 50 ms by default
	until atomic.Pointer[time.Time]
	held  atomic.Int32
}

func (r *f3Radio) wire(ctx context.Context, from, to net.Conn) {
	delay := 50 * time.Millisecond
	if r != nil && r.delay > 0 {
		delay = r.delay
	}
	type segment struct {
		due  time.Time
		data []byte
	}
	q := make(chan segment, 128)
	go func() {
		defer close(q)
		for {
			buf := make([]byte, 32<<10)
			n, err := from.Read(buf)
			if n > 0 {
				select {
				case q <- segment{time.Now().Add(delay), buf[:n]}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for seg := range q {
		if d := time.Until(seg.due); d > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(d):
			}
		}
		if r != nil {
			if until := r.until.Load(); until != nil && time.Until(*until) > 0 {
				r.held.Add(1)
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Until(*until)):
				}
			}
		}
		if _, err := to.Write(seg.data); err != nil {
			return
		}
	}
}

func (r *f3Radio) attach(ctx context.Context, conn net.Conn) net.Conn {
	ctx, cancel := context.WithCancel(ctx)
	app, wire := net.Pipe()
	context.AfterFunc(ctx, func() { wire.Close(); conn.Close() })
	go func() { defer cancel(); r.wire(ctx, wire, conn) }()
	go func() { defer cancel(); r.wire(ctx, conn, wire) }()
	return app
}

// MIST_F3_LOAD=1 go test -count=1 -timeout=8m -v -run '^TestF3RadioPause$' .
func TestF3RadioPause(t *testing.T) {
	if os.Getenv("MIST_F3_LOAD") != "1" {
		t.Skip("set MIST_F3_LOAD=1 for the loopback pause matrix")
	}
	for _, ms := range []int{0, 100, 250, 400, 700} {
		if ms == 700 {
			t.Run("idle/700", func(t *testing.T) { checkF3Radio(t, "idle", ms) })
		}
		if ms > 0 {
			t.Run(fmt.Sprintf("request/%d", ms), func(t *testing.T) { checkF3Radio(t, "request", ms) })
		}
		t.Run(fmt.Sprintf("bulk/%d", ms), func(t *testing.T) { checkF3Radio(t, "bulk", ms) })
	}
}

func checkF3Radio(t *testing.T, mode string, ms int) {
	checkF3Transfer(t, mode, ms, session.Options{})
}

func TestF3SingleTransferPause(t *testing.T) {
	if os.Getenv("MIST_F3_LOAD") != "1" {
		t.Skip("set MIST_F3_LOAD=1 for the loopback pause matrix")
	}
	for _, ms := range []int{100, 250, 400, 700} {
		t.Run(fmt.Sprint(ms), func(t *testing.T) {
			checkF3Transfer(t, "single", ms, session.Options{})
		})
	}
}

func TestF3OneWayPause(t *testing.T) {
	if os.Getenv("MIST_F3_LOAD") != "1" {
		t.Skip("set MIST_F3_LOAD=1 for the loopback pause matrix")
	}
	for _, mode := range []string{"download", "upload"} {
		for _, ms := range []int{100, 250, 400, 700} {
			t.Run(fmt.Sprintf("%s/%d", mode, ms), func(t *testing.T) {
				var opts session.Options
				// The ordinary test must exercise exactly the shipping defaults.
				// The optional fast policy reproduces the former failure.
				if os.Getenv("MIST_F3_FAST_RADIO") == "1" {
					opts.PauseTolerance = 455 * time.Millisecond
				}
				checkF3Transfer(t, mode, ms, opts)
			})
		}
	}
}

func checkF3Transfer(t *testing.T, mode string, ms int, opts session.Options) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	addr, active, accepted := streamEchoServer(t, deadline)
	oneWay := mode == "download" || mode == "upload"
	origin := make(chan net.Conn, 1)
	var opens atomic.Int32
	exit := session.NewServer(session.ServerConfig{Dial: func(c context.Context, _ string, network, target string) (net.Conn, error) {
		if target != addr {
			return nil, session.ErrRefused
		}
		if oneWay {
			if opens.Add(1) != 1 {
				return nil, session.ErrRefused
			}
			local, remote := net.Pipe()
			origin <- remote
			return local, nil
		}
		return new(net.Dialer).DialContext(c, network, target)
	}})
	defer exit.Close()
	handler := pipe.Handler(func(k string) (string, bool) { return "device", k == "fixture" }, exit.Serve)
	var helloA, helloB atomic.Int32
	a := pathServer(t, handler, &helloA)
	b := pathServer(t, handler, &helloB)
	addrA, addrB := a.Listener.Addr().String(), b.Listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	var radio f3Radio
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(dial context.Context, network, target string) (net.Conn, error) {
			var r *f3Radio // B has the same 100 ms RTT and no pause.
			switch target {
			case addrA:
				r = &radio
			case addrB:
			default:
				return nil, session.ErrRefused
			}
			conn, err := new(net.Dialer).DialContext(dial, network, target)
			if err != nil {
				return nil, err
			}
			return r.attach(ctx, conn), nil
		},
	}}
	defer hc.CloseIdleConnections()
	c, err := NewClientWithOptions(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, "fixture", hc, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if oneWay {
		stream, err := c.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		service := <-origin
		defer service.Close()
		stream.SetDeadline(deadline)
		service.SetDeadline(deadline)
		src, dst := service, stream
		if mode == "upload" {
			src, dst = dst, src
		}
		payload := streamPayload(1, 1, 2<<20)
		got := make([]byte, len(payload))
		sent := make(chan error, 1)
		go func() {
			_, err := src.Write(payload)
			sent <- err
		}()
		const prefix = 256 << 10
		if _, err := io.ReadFull(dst, got[:prefix]); err != nil {
			t.Fatal(err)
		}
		until := time.Now().Add(time.Duration(ms) * time.Millisecond)
		radio.until.Store(&until)
		if _, err := io.ReadFull(dst, got[prefix:]); err != nil {
			t.Fatal(err)
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		st := c.Stats()
		t.Logf("mode=%s pause_ms=%d tolerance_ms=%d epoch=%d false_switch=%t", mode, ms, opts.PauseTolerance.Milliseconds(), st.Epoch, st.Epoch != 1)
		if !bytes.Equal(payload, got) || opens.Load() != 1 || radio.held.Load() == 0 || st.Epoch != 1 || !st.Connected || st.Path != addrA {
			t.Fatalf("one-way transfer: %+v", st)
		}
		return
	}
	n, size := 1, 1024
	if mode == "single" {
		size = 2 << 20
	}
	if mode == "bulk" {
		n, size = 64, 2<<20
	}
	streams := make([]net.Conn, n)
	data := make([][]byte, n)
	var tasks sync.WaitGroup
	// Verify the live path on every stream before injecting a fault.
	for i := range streams {
		tasks.Go(func() {
			conn, err := c.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Error(err)
				return
			}
			streams[i] = conn
			conn.SetDeadline(deadline)
			if _, err := conn.Write([]byte{byte(i)}); err != nil {
				t.Error(err)
				return
			}
			var got [1]byte
			if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != byte(i) {
				t.Errorf("warmup %d: %v", i, err)
				return
			}
			data[i] = streamPayload(i, ms/10, size)
		})
	}
	tasks.Wait()
	if t.Failed() {
		return
	}
	for c.Stats().Buffered != 0 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if s := c.Stats(); ctx.Err() != nil || !s.Connected || s.Epoch != 1 || s.Path != addrA || s.Streams != n || !s.ProtectedResume {
		t.Fatalf("warmup: %+v", s)
	}
	warmB := helloB.Load()
	hold := func() {
		until := time.Now().Add(time.Duration(ms) * time.Millisecond)
		radio.until.Store(&until)
	}
	started := time.Now()
	if mode == "request" || mode == "idle" {
		hold()
		// No application data is outstanding when an idle radio goes to sleep.
		if mode == "idle" {
			time.Sleep(time.Duration(ms) * time.Millisecond)
		}
	}
	var first sync.WaitGroup
	first.Add(n)
	for i, conn := range streams {
		tasks.Go(func() {
			if nw, err := conn.Write(data[i]); err != nil || nw != size {
				t.Errorf("write %d: %d/%d: %v", i, nw, size, err)
			}
		})
		tasks.Go(func() {
			var buf [32 << 10]byte
			for off := 0; off < size; {
				part := buf[:min(len(buf), size-off)]
				_, err := io.ReadFull(conn, part)
				if off == 0 {
					first.Done()
				}
				if err != nil || !bytes.Equal(part, data[i][off:off+len(part)]) {
					t.Errorf("echo %d at %d: %v", i, off, err)
					return
				}
				off += len(part)
			}
		})
	}
	first.Wait()
	if mode == "request" {
		t.Logf("pause_ms=%d first_1KiB_ms=%.2f", ms, float64(time.Since(started))/float64(time.Millisecond))
	}
	if mode == "bulk" || mode == "single" {
		// Inject only once all streams have already echoed at least 32 KiB.
		hold()
	}
	tasks.Wait()
	if t.Failed() {
		return
	}
	if ms > 0 && radio.held.Load() == 0 {
		t.Fatal("pause did not intercept any bytes")
	}
	// A second, distinct message also catches a duplicate suffix and a
	// transition scheduled just as the first reply reaches the application.
	for i, conn := range streams {
		tasks.Go(func() {
			marker := streamPayload(i, 255, 32)
			if _, err := conn.Write(marker); err != nil {
				t.Error(err)
				return
			}
			var tail [32]byte
			if _, err := io.ReadFull(conn, tail[:]); err != nil || !bytes.Equal(tail[:], marker) {
				t.Errorf("trailing echo %d: %v", i, err)
			}
		})
	}
	tasks.Wait()
	s := c.Stats()
	switched := s.Epoch != 1 || s.Path != addrA
	t.Logf("mode=%s pause_ms=%d RTT_ms=100 streams=%d bytes_each=%d held=%d tls_A=%d tls_B=%d warm_B=%d epoch=%d false_switch=%t", mode, ms, n, size, radio.held.Load(), helloA.Load(), helloB.Load(), warmB, s.Epoch, switched)
	// Preparing B alone is fine. A changed epoch catches even a fast switch back.
	if switched || !s.Connected || s.Streams != n || int(active.Load()) != n || int(accepted.Load()) != n {
		t.Fatalf("unnecessary transition or origin lost: stats=%+v active=%d accepted=%d", s, active.Load(), accepted.Load())
	}
}
