package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

// A deterministic fault on the loopback client socket below TLS. Count
// encrypted octets after the test TCP stream is open, including H2 control
// records. No knowledge of TLS record boundaries or application content.
type f0Budget struct {
	mu           sync.Mutex
	armed        bool
	mode         string
	limit        int
	passed, held [2]int // client->A, A->client
	first        time.Time
}

// Reserve a prefix before I/O, without holding mu across a socket call.
// An affected direction stays silent until that path is discarded.
func (g *f0Budget) prefix(direction, n int) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.armed {
		return n
	}
	allowed := n
	switch g.mode {
	case "up":
		if direction == 0 {
			allowed = min(n, g.limit-g.passed[0])
		}
	case "down":
		if direction == 1 {
			allowed = min(n, g.limit-g.passed[1])
		}
	case "both":
		allowed = min(n, g.limit-g.passed[0]-g.passed[1])
	}
	if allowed < n && g.first.IsZero() {
		g.first = time.Now()
	}
	g.passed[direction] += allowed
	g.held[direction] += n - allowed
	return allowed
}

type f0Socket struct {
	net.Conn
	gate *f0Budget
}

func (c *f0Socket) Write(b []byte) (int, error) {
	send := c.gate.prefix(0, len(b))
	if send > 0 {
		n, err := c.Conn.Write(b[:send])
		if err != nil {
			return n, err
		}
		if n != send {
			return n, io.ErrShortWrite
		}
	}
	// No synthetic EOF, error or cancellation to shortcut failure detection.
	return len(b), nil
}

func (c *f0Socket) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		keep := c.gate.prefix(1, n)
		if keep > 0 || n == 0 || err != nil {
			return keep, err
		}
	}
}

// MIST_F0_FREEZE=1 go test -count=3 -timeout=3m -v -run '^TestF0Freeze$' .
func TestF0Freeze(t *testing.T) {
	if os.Getenv("MIST_F0_FREEZE") != "1" {
		t.Skip("set MIST_F0_FREEZE=1 for encrypted byte-budget faults on loopback")
	}
	t.Run("control", func(t *testing.T) { checkF0Freeze(t, "control", 0) })
	for _, mode := range []string{"up", "down", "both"} {
		for _, kib := range []int{8, 16, 32} {
			t.Run(fmt.Sprintf("%s/%d", mode, kib), func(t *testing.T) { checkF0Freeze(t, mode, kib<<10) })
		}
	}
}

func checkF0Freeze(t *testing.T, mode string, limit int) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	target := listener.Addr().String()
	var opens, helloA, helloB atomic.Int32
	exit := session.NewServer(session.ServerConfig{Dial: func(cx context.Context, _ string, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != target || opens.Add(1) != 1 {
			return nil, session.ErrRefused
		}
		return new(net.Dialer).DialContext(cx, network, addr)
	}})
	defer exit.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == "fixture" }, exit.Serve)
	a := pathServer(t, handler, &helloA)
	b := pathServer(t, handler, &helloB)
	addrA, addrB := a.Listener.Addr().String(), b.Listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	gate := &f0Budget{mode: mode, limit: limit}
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(cx context.Context, network, addr string) (net.Conn, error) {
			if addr != addrA && addr != addrB {
				return nil, session.ErrRefused
			}
			conn, err := new(net.Dialer).DialContext(cx, network, addr)
			if err != nil || addr == addrB {
				return conn, err
			}
			return &f0Socket{Conn: conn, gate: gate}, nil
		},
	}}
	defer hc.CloseIdleConnections()
	switched := make(chan time.Time, 1)
	opts := session.Options{OnEvent: func(e session.PathSwitch) {
		if e.From == addrA && e.To == addrB && e.Epoch == 2 {
			select {
			case switched <- time.Now():
			default:
			}
		}
	}}
	c, err := NewDeviceClientWithOptions(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, pipe.Device{ID: "fixture", PrivateKey: priv}, hc, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stream, err := c.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if st := c.Stats(); !st.Connected || st.Epoch != 1 || st.Path != addrA || st.Streams != 1 || !st.DeviceAuthenticated || !st.ProtectedResume {
		t.Fatalf("before fault: %+v", st)
	}

	// Independent payloads in both directions force progress even when one
	// direction of A never delivers a complete TLS record.
	const size = 2 << 20
	up, down := streamPayload(0, 1, size), streamPayload(1, 1, size)
	exchange := func(upload, download []byte) {
		t.Helper()
		result := make(chan error, 4)
		send := func(dst net.Conn, body []byte) {
			n, err := dst.Write(body)
			if err == nil && n != len(body) {
				err = io.ErrShortWrite
			}
			result <- err
		}
		read := func(src net.Conn, want []byte) {
			got := make([]byte, len(want))
			n, err := io.ReadFull(src, got)
			if err == nil && !bytes.Equal(got, want) {
				err = fmt.Errorf("payload mismatch after %d bytes", n)
			}
			result <- err
		}
		go send(stream, upload)
		go send(peer, download)
		go read(stream, download)
		go read(peer, upload)
		for range 4 {
			if err := <-result; err != nil {
				t.Fatalf("exchange: %v, stats=%+v", err, c.Stats())
			}
		}
	}
	gate.mu.Lock()
	gate.armed = true
	gate.mu.Unlock()
	start := time.Now()
	exchange(up, down)
	complete := time.Now()
	st := c.Stats()
	if !st.Connected || st.Streams != 1 || !st.ProtectedResume || !st.DeviceAuthenticated || exit.ResumeReuses() != 0 || opens.Load() != 1 {
		t.Fatalf("identity or origin changed: opens=%d, stats=%+v", opens.Load(), st)
	}
	gate.mu.Lock()
	passed, held, first := gate.passed, gate.held, gate.first
	gate.mu.Unlock()
	var switchMS float64
	if limit == 0 {
		if !first.IsZero() || passed[0] < size || passed[1] < size || st.Epoch != 1 || st.Resumes != 0 || st.Path != addrA {
			t.Fatalf("invalid control: %+v, passed=%v", st, passed)
		}
	} else {
		hit := mode == "up" && passed[0] == limit && held[0] > 0 && held[1] == 0 ||
			mode == "down" && passed[1] == limit && held[1] > 0 && held[0] == 0 ||
			mode == "both" && passed[0]+passed[1] == limit && held[0] > 0 && held[1] > 0
		if !hit || first.IsZero() || st.Epoch != 2 || st.Resumes != 1 || st.Path != addrB || st.LastSwitch.Cause != session.CauseTimeout && st.LastSwitch.Cause != session.CauseBlocked {
			t.Fatalf("unexpected fault or handoff: passed=%v held=%v stats=%+v", passed, held, st)
		}
		select {
		case at := <-switched:
			if !at.After(first) {
				t.Fatal("switch preceded fault")
			}
			switchMS = float64(at.Sub(first)) / float64(time.Millisecond)
		case <-ctx.Done():
			t.Fatal("missing A to B event")
		}
	}
	// The marker is generated only after delivery of both complete files.
	// Check EOF at both ends too, so no duplicated suffix can go unnoticed.
	exchange(streamPayload(0, 2, 32), streamPayload(1, 2, 32))
	if err := stream.(*session.Stream).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for _, conn := range []net.Conn{stream, peer} {
		if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatalf("unexpected tail n=%d err=%v", n, err)
		}
	}
	// No explicit Stream.Close here. Both FINs and the final ACKs should
	// return the stream slot while the owning session remains connected.
	for until := time.Now().Add(2 * time.Second); c.Stats().Streams != 0 && time.Now().Before(until); {
		time.Sleep(time.Millisecond)
	}
	final := c.Stats()
	if !final.Connected || final.Epoch != st.Epoch || opens.Load() != 1 || exit.ResumeReuses() != 0 || final.Streams != 0 || final.Buffered != 0 {
		t.Fatalf("changed during proof: %+v", final)
	}
	cause := string(st.LastSwitch.Cause)
	if cause == "" {
		cause = "none"
	}
	t.Logf("mode=%s limit_bytes=%d passed_up=%d passed_down=%d held_up=%d held_down=%d bytes_each=%d epoch=%d resumes=%d origins=%d switch_ms=%.2f files_ms=%.2f cause=%s signed=%t protected=%t reuses=%d streams_after=%d",
		mode, limit, passed[0], passed[1], held[0], held[1], size, st.Epoch, st.Resumes, opens.Load(), switchMS,
		float64(complete.Sub(start))/float64(time.Millisecond), cause, st.DeviceAuthenticated, st.ProtectedResume, exit.ResumeReuses(), final.Streams)
}
