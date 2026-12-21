package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/mistgate/mist/frame"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

type fault struct {
	net.Conn
	cut         int
	lostWelcome bool
	used        bool
}

func (f *fault) Write(p []byte) (int, error) {
	if !f.used && len(p) >= frame.Header && (f.lostWelcome && p[1] == byte(frame.Welcome) || !f.lostWelcome && p[1] == byte(frame.Data)) {
		f.used = true
		n, _ := f.Conn.Write(p[:f.cut%len(p)])
		f.Conn.Close()
		return n, io.ErrUnexpectedEOF
	}
	return f.Conn.Write(p)
}
func echo(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	hits := new(atomic.Int32)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			hits.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l.Addr().String(), hits
}
func dial(ctx context.Context, _ string, network, addr string) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, network, addr)
}
func testPath(server *Server, owner string) Path {
	return Path{owner, func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go server.Serve(ctx, owner, b)
		return a, nil
	}}
}
func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatal(what)
}
func roundTrip(t *testing.T, c net.Conn, p []byte) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	sent := make(chan error, 1)
	go func() { _, e := c.Write(p); sent <- e }()
	b := make([]byte, len(p))
	n, e := io.ReadFull(c, b)
	if e != nil || !bytes.Equal(b, p) {
		t.Fatalf("received %d/%d: %v", n, len(p), e)
	}
	if e := <-sent; e != nil {
		t.Fatal(e)
	}
}
func TestRepeatedFailover(t *testing.T) {
	for _, profile := range []string{"base", "tlv", "proof"} {
		checkCuts(t, 5, profile)
	}
}

// TestCutMatrix is opt-in to keep ordinary unit tests short.
func TestCutMatrix(t *testing.T) {
	if os.Getenv("MIST_CUT_MATRIX") != "1" {
		t.Skip("set MIST_CUT_MATRIX=1 for 2,048 sessions per profile")
	}
	for _, profile := range []string{"base", "tlv", "proof"} {
		for i := range 2048 {
			if !t.Run(profile+"/"+fmt.Sprint(i), func(t *testing.T) {
				checkCuts(t, uint64(i), profile)
			}) {
				return
			}
		}
	}
}
func checkCuts(t *testing.T, seed uint64, profile string) {
	negotiated, protected := profile != "base", profile == "proof"
	addr, hits := echo(t)
	srv := NewServer(ServerConfig{Dial: dial})
	defer srv.Close()
	var calls atomic.Int32
	rng := rand.New(rand.NewPCG(4, seed))
	paths := []Path{}
	for _, name := range []string{"a", "b", "c"} {
		paths = append(paths, Path{name, func(ctx context.Context) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			i := calls.Add(1)
			left, right := a, b
			if i == 3 {
				size := frame.Header
				if negotiated {
					size += len(localSettings(0, true, true).appendTo(nil))
				}
				if protected {
					size += 4 + len(secret{})
				}
				right = &fault{Conn: b, lostWelcome: true, cut: rng.IntN(size)}
			} else if i <= 12 {
				if i%2 == 0 {
					right = &fault{Conn: b, cut: rng.IntN(1 << 14)}
				} else {
					left = &fault{Conn: a, cut: rng.IntN(1 << 14)}
				}
			}
			if protected {
				left, right = proofConn{settingsConn{left}, byte(i), true}, proofConn{settingsConn{right}, byte(i), true}
			} else if negotiated {
				left, right = settingsConn{left}, settingsConn{right}
			}
			go srv.Serve(ctx, "alice", right)
			return left, nil
		}})
	}
	c, e := Connect(t.Context(), paths)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	st, e := c.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	p := make([]byte, Window*8)
	for i := range p {
		p[i] = byte(i*31 + i/37)
	}
	// A faulty path breaks only at its first DATA write. A single exchange can end before the last of them is
	// reached, so keep exchanging on the same stream until all twelve have broken and the healthy thirteenth carries it.
	roundTrip(t, st, p)
	for round := 0; c.Stats().Epoch < 13 && round < 64; round++ {
		roundTrip(t, st, p)
	}
	if c.Stats().Epoch != 13 || c.Stats().Negotiated != negotiated || c.Stats().ProtectedResume != protected || srv.ResumeReuses() != 0 || hits.Load() != 1 {
		t.Fatal(c.Stats(), hits.Load())
	}
	if e = st.(*Stream).CloseWrite(); e != nil {
		t.Fatal(e)
	}
	if n, e := st.Read(p); n != 0 || e != io.EOF {
		t.Fatalf("tail %d %v", n, e)
	}
	st.Close()
	until(t, "stream retained", func() bool { return c.Stats().Streams == 0 })
}
func TestIsolationLimitsAndRevoke(t *testing.T) {
	addr, _ := echo(t)
	srv := NewServer(ServerConfig{Dial: dial, PerPrincipal: 1})
	defer srv.Close()
	client, e := Connect(t.Context(), []Path{testPath(srv, "first")})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	if c, e := Connect(t.Context(), []Path{testPath(srv, "first")}); !errors.Is(e, ErrCapacity) {
		if c != nil {
			c.Close()
		}
		t.Fatal(e)
	}
	second, e := Connect(t.Context(), []Path{testPath(srv, "neighbor")})
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	slow, e := client.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer slow.Close()
	slow.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
	// More than the loopback socket buffers on both legs of the echo can absorb (Linux autotunes them to several MiB each).
	if _, e = slow.Write(make([]byte, 64<<20)); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(e)
	}
	if b := client.Stats().Buffered; b > 2*Window {
		t.Fatal(b)
	}
	fast, e := client.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	roundTrip(t, fast, []byte("neighbor"))
	fast.Close()
	if srv.Kick("first") != 1 {
		t.Fatal("kick")
	}
	until(t, "client did not stop", func() bool {
		select {
		case <-client.Done():
			return true
		default:
			return false
		}
	})
	peer, e := second.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	roundTrip(t, peer, []byte("still here"))
	peer.Close()
}

func TestDuplicateAndStaleProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 15))
	for i := range 2048 {
		s := newState(t.Context())
		l := newLink(nil, 1)
		s.link = l
		s.epoch = 1
		st := s.create(7, "tcp", "example.org:443", nil)
		st.opened = true
		n := rng.IntN(4096) + 1
		body := bytes.Repeat([]byte{byte(i), byte(i >> 8)}, n)
		cut := 1 + rng.IntN(len(body))
		first := frame.Record{Epoch: 1, ID: 7, Kind: frame.Data, Body: body[:cut]}
		if e := s.apply(l, first); e != nil {
			t.Fatal(e)
		}
		s.link = newLink(nil, 2)
		s.epoch = 2
		if e := s.apply(l, first); e == nil {
			t.Fatal("stale epoch accepted")
		}
		first.Epoch = 2
		first.Body = body
		if e := s.apply(s.link, first); e != nil || !bytes.Equal(queueSnapshot(&st.recv), body) {
			t.Fatal(i, e)
		}
		first.Pos = uint64(len(body) + 1)
		if e := s.apply(s.link, first); e != nil || st.reset != frame.Protocol {
			t.Fatal("gap accepted")
		}
		s.cancel()
	}
}
func TestUDP(t *testing.T) {
	addr, e := net.ListenPacket("udp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer addr.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := addr.ReadFrom(buf)
			if err != nil {
				return
			}
			addr.WriteTo(buf[:n], src)
		}
	}()
	srv := NewServer(ServerConfig{Dial: dial})
	defer srv.Close()
	c, e := Connect(t.Context(), []Path{testPath(srv, "udp")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	st, e := c.DialContext(t.Context(), "udp", addr.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	if _, e = st.Write(make([]byte, frame.MaxPacket+1)); !errors.Is(e, ErrPacket) {
		t.Fatal(e)
	}
	for i := range 10 {
		roundTrip(t, st, []byte(fmt.Sprintf("test-%d", i)))
	}
}

type muted struct {
	net.Conn
	silent atomic.Bool
}

func (p *muted) Write(b []byte) (int, error) {
	if p.silent.Load() {
		return len(b), nil
	}
	return p.Conn.Write(b)
}

func TestBriefPauseThenSilentOneWayLoss(t *testing.T) {
	addr, hits := echo(t)
	srv := NewServer(ServerConfig{Dial: dial})
	defer srv.Close()
	primary := new(muted)
	a := Path{Name: "A", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
		left, right := net.Pipe()
		primary.Conn = left
		go srv.Serve(ctx, "account", right)
		return primary, nil
	}}
	c, e := Connect(t.Context(), []Path{a, testPath(srv, "account")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	stream, e := c.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	roundTrip(t, stream, []byte("before pause"))
	primary.silent.Store(true)
	time.Sleep(90 * time.Millisecond)
	primary.silent.Store(false)
	roundTrip(t, stream, []byte("after pause"))
	if c.Stats().Epoch != 1 {
		t.Fatal(c.Stats())
	}
	// Wait for consumption ACKs before suppressing every upstream write.
	until(t, "unacknowledged bytes", func() bool { return c.Stats().Buffered == 0 })
	primary.silent.Store(true)
	start := time.Now()
	roundTrip(t, stream, []byte("recover"))
	t.Logf("first echo after upstream blackhole: %v", time.Since(start))
	if c.Stats().Epoch != 2 || hits.Load() != 1 {
		t.Fatal(c.Stats(), hits.Load())
	}
}
func TestRejectStaleAndForeignResume(t *testing.T) {
	srv := NewServer(ServerConfig{Dial: dial})
	defer srv.Close()
	c, e := Connect(t.Context(), []Path{testPath(srv, "alice")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for _, tc := range []struct {
		id    string
		epoch uint64
	}{{"alice", 1}, {"mallory", 2}} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(2 * time.Second))
		go srv.Serve(t.Context(), tc.id, b)
		if e = frame.Write(a, frame.Record{Kind: frame.Resume, Epoch: tc.epoch, Body: c.key[:]}); e != nil {
			t.Fatal(e)
		}
		r, e := frame.Read(a)
		a.Close()
		if e != nil || r.Kind != frame.Reject {
			t.Fatal(e, r)
		}
	}
	addr, _ := echo(t)
	stream, e := c.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	roundTrip(t, stream, []byte("same primary"))
	stream.Close()
	c.Close()
	until(t, "explicit close still occupies session", func() bool { return len(srv.Counts()) == 0 })
}
func TestRestartIsTerminal(t *testing.T) {
	addr, hits := echo(t)
	first := NewServer(ServerConfig{Dial: dial})
	second := NewServer(ServerConfig{Dial: dial})
	defer second.Close()
	c, e := Connect(t.Context(), []Path{testPath(first, "alice"), testPath(second, "alice")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	stream, e := c.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	roundTrip(t, stream, []byte("one"))
	first.Close()
	b := make([]byte, 16)
	if _, e = stream.Read(b); !errors.Is(e, ErrExpired) {
		t.Fatalf("expected expired: %v", e)
	}
	if hits.Load() != 1 || len(second.Counts()) != 0 {
		t.Fatal("replayed after exit loss")
	}
	<-c.Done()
	if c.Stats().Streams != 0 || c.Stats().Buffered != 0 {
		t.Fatal(c.Stats())
	}
}

func TestFlappingPeerIsRateLimited(t *testing.T) {
	var count atomic.Int32
	p := Path{Name: "flap", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		count.Add(1)
		go func() {
			defer b.Close()
			r, e := frame.Read(b)
			if e == nil {
				frame.Write(b, frame.Record{Kind: frame.Welcome, Epoch: r.Epoch})
			}
		}()
		return a, nil
	}}
	c, e := Connect(t.Context(), []Path{p})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	until(t, "did not reconnect", func() bool { return count.Load() >= 13 })
	time.Sleep(250 * time.Millisecond)
	if n := count.Load(); n > 15 {
		t.Fatalf("unbounded reconnects: %d", n)
	}
}

func TestStartedSessionCannotBeRecreated(t *testing.T) {
	addr, hits := echo(t)
	srv := NewServer(ServerConfig{Dial: dial})
	defer srv.Close()
	c, e := Connect(t.Context(), []Path{testPath(srv, "alice")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	stream, e := c.DialContext(t.Context(), "tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer stream.Close()
	roundTrip(t, stream, []byte("opened"))
	// A newer epoch, so only the repeated START itself can be the reason to refuse.
	a, b := net.Pipe()
	defer a.Close()
	a.SetDeadline(time.Now().Add(2 * time.Second))
	go srv.Serve(t.Context(), "alice", b)
	if e = frame.Write(a, frame.Record{Kind: frame.Start, Epoch: c.Stats().Epoch + 1, Body: c.key[:]}); e != nil {
		t.Fatal(e)
	}
	if r, e := frame.Read(a); e != nil || r.Kind != frame.Reject || r.Pos != frame.Expired {
		t.Fatal("repeated START after OPEN:", r, e)
	}
	roundTrip(t, stream, []byte("same session"))
	if hits.Load() != 1 {
		t.Fatal("origin redialed")
	}
}

func TestAckDoesNotStarveReverseWrite(t *testing.T) {
	s := newState(t.Context())
	defer s.stop(net.ErrClosed)
	st := s.create(1, "tcp", "localhost:80", nil)
	st.opened = true
	st.openSent = true
	st.send.Write([]byte("reverse"))
	st.localFin = true
	for _, kind := range []frame.Kind{frame.Ack, frame.Data, frame.Ack, frame.Fin} {
		st.wantAck = true
		if r := st.next(); r.Kind != kind {
			t.Fatalf("got %d want %d", r.Kind, kind)
		}
	}
}

func TestFailedOriginDialFreesPartialConnection(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	srv := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) { return a, ErrRefused }})
	defer srv.Close()
	c, e := Connect(t.Context(), []Path{testPath(srv, "fixture")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if _, e = c.DialContext(t.Context(), "tcp", "localhost:80"); !errors.Is(e, ErrRefused) {
		t.Fatal(e)
	}
	b.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = b.Read(make([]byte, 1)); e != io.EOF {
		t.Fatal(e)
	}
}
