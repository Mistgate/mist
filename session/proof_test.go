package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/frame"
)

// A deterministic authenticated transport for session-only tests. The HTTPS
// integration suite independently exercises real TLS bindings and Ed25519.
type proofConn struct {
	settingsConn
	contextID byte
	signed    bool
}

func (p proofConn) MistResumeBinding() []byte { return bytes.Repeat([]byte{p.contextID}, 32) }
func (p proofConn) MistDevice() bool          { return p.signed }

func proofPath(epoch uint64, marker byte) *link {
	return newLink(proofConn{settingsConn{}, marker, true}, epoch)
}

func proofRecord(t *testing.T, c *clientProof, l *link, kind frame.Kind) frame.Record {
	t.Helper()
	body, err := c.request(l, kind, localSettings(0, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, c.key[:]) || kind == frame.Resume && bytes.Contains(body, c.token[:]) {
		t.Fatal("sent session key or resume token")
	}
	return frame.Record{Kind: kind, Epoch: l.epoch, Body: body}
}

var handshakeCodec = frame.Codec{Settings: true}

func handshakePair(t *testing.T, s *Server, owner string, l *link) net.Conn {
	t.Helper()
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(4 * time.Second))
	t.Cleanup(func() { a.Close() })
	var rw io.ReadWriteCloser = settingsConn{b}
	if l.binding != nil {
		rw = proofConn{settingsConn{b}, l.binding[0], l.device}
	}
	go s.Serve(t.Context(), owner, rw)
	return a
}

func proofExchange(t *testing.T, s *Server, owner string, l *link, r frame.Record, client *clientProof) net.Conn {
	t.Helper()
	a := handshakePair(t, s, owner, l)
	if err := handshakeCodec.Write(a, r); err != nil {
		t.Fatal(err)
	}
	reply, err := handshakeCodec.Read(a)
	if err != nil || reply.Epoch != r.Epoch {
		t.Fatalf("handshake epoch %d: %v", r.Epoch, err)
	}
	if client == nil {
		if reply.Kind != frame.Reject || reply.Pos != frame.Expired || len(reply.Body) != 0 {
			t.Fatalf("expected uniform rejection, got kind %d code %d", reply.Kind, reply.Pos)
		}
		a.Close()
		return nil
	}
	if reply.Kind != frame.Welcome {
		t.Fatalf("handshake kind %d code %d", reply.Kind, reply.Pos)
	}
	old := client.token
	params, err := client.welcome(l, reply.Body)
	if err != nil || client.token == old {
		t.Fatal("missing or unrotated token")
	}
	if err := l.confirmSettings(localSettings(0, true, true), params, r.Kind == frame.Start); err != nil {
		t.Fatal(err)
	}
	return a
}

func proveLive(t *testing.T, a net.Conn, epoch uint64) {
	t.Helper()
	if err := frame.Write(a, frame.Record{Epoch: epoch, Kind: frame.Ping, Pos: 37}); err != nil {
		t.Fatal(err)
	}
	r, err := frame.Read(a)
	if err != nil || r.Kind != frame.Pong || r.Pos != 37 || r.Epoch != epoch {
		t.Fatalf("lost active path: %v", err)
	}
}

func TestProofInvalidClaimsLeaveOwnerLive(t *testing.T) {
	s := NewServer(ServerConfig{Dial: dial})
	defer s.Close()
	var c clientProof
	a := proofPath(1, 1)
	start := proofRecord(t, &c, a, frame.Start)
	conn := proofExchange(t, s, "one", a, start, &c)
	before := c
	b := proofPath(2, 2)
	resume := proofRecord(t, &c, b, frame.Resume)
	// Identical request on a different channel, unknown ID, modified MAC,
	// modified authenticated GREASE, wrong epoch, and incorrect principal.
	proofExchange(t, s, "one", proofPath(2, 3), resume, nil)
	for _, i := range []int{0, 32, 35, 43, 44, len(resume.Body) - 1} {
		bad := resume
		bad.Body = bytes.Clone(bad.Body)
		bad.Body[i] ^= 1
		proofExchange(t, s, "one", b, bad, nil)
	}
	bad := resume
	bad.Epoch++
	proofExchange(t, s, "one", b, bad, nil)
	proofExchange(t, s, "other", b, resume, nil)
	bearer := proofPath(2, 4)
	bearer.device = false
	proofExchange(t, s, "one", bearer, proofRecord(t, &c, bearer, frame.Resume), nil)
	legacy := newLink(settingsConn{}, 2)
	for _, kind := range []frame.Kind{frame.Start, frame.Resume} {
		proofExchange(t, s, "one", legacy, frame.Record{Kind: kind, Epoch: 2, Body: localSettings(0, true, true).appendTo(c.id[:])}, nil)
	}
	dup := proofPath(2, 5)
	// A second START using a known public ID cannot replace an idle owner.
	dupStart := start
	dupStart.Epoch = 2
	proofExchange(t, s, "one", dup, dupStart, nil)
	proveLive(t, conn, 1)
	conn = proofExchange(t, s, "one", b, resume, &c)
	proveLive(t, conn, 2)
	proofExchange(t, s, "one", proofPath(2, 6), resume, nil)
	wrong := before
	wrong.token[0] ^= 1
	d := proofPath(3, 7)
	proofExchange(t, s, "one", d, proofRecord(t, &wrong, d, frame.Resume), nil)
	proveLive(t, conn, 2)
	if s.ResumeReuses() != 0 || s.Counts()["one"] != 1 {
		t.Fatal("invalid claim affected the session")
	}
}

func TestProofReuseRevokesOnlyMatchingSession(t *testing.T) {
	var events atomic.Int32
	var s *Server
	s = NewServer(ServerConfig{Dial: dial, OnResumeReuse: func(owner string) {
		if owner != "one" || s.Counts()["one"] != 1 {
			t.Error("wrong principal or state not retired before audit")
		}
		events.Add(1)
	}})
	defer s.Close()
	var c, other clientProof
	a := proofPath(1, 1)
	proofExchange(t, s, "one", a, proofRecord(t, &c, a, frame.Start), &c)
	x := proofPath(1, 9)
	neighbor := proofExchange(t, s, "one", x, proofRecord(t, &other, x, frame.Start), &other)
	old := c
	b := proofPath(2, 2)
	active := proofExchange(t, s, "one", b, proofRecord(t, &c, b, frame.Resume), &c)
	proveLive(t, active, 2)
	// Valid fresh proof with a previously spent token, even inside grace.
	d := proofPath(3, 3)
	reused := proofRecord(t, &old, d, frame.Resume)
	proofExchange(t, s, "one", d, reused, nil)
	proofExchange(t, s, "one", d, reused, nil)
	if _, err := frame.Read(active); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("revoked path: %v", err)
	}
	if events.Load() != 1 || s.ResumeReuses() != 1 {
		t.Fatal("missing or duplicate reuse event")
	}
	proveLive(t, neighbor, 1)
}

func TestProofLostWelcomeBound(t *testing.T) {
	// Two lost WELCOMEs in a row must not end a session the client can still recover.
	if retryGrace < defaultRetryBudget {
		t.Fatalf("retry grace %v shorter than the client retry budget %v", retryGrace, defaultRetryBudget)
	}
	s := NewServer(ServerConfig{Dial: dial})
	defer s.Close()
	var c clientProof
	a := proofPath(1, 1)
	proofExchange(t, s, "one", a, proofRecord(t, &c, a, frame.Start), &c)
	old := c
	b := proofPath(2, 2)
	proofExchange(t, s, "one", b, proofRecord(t, &c, b, frame.Resume), &c)
	d := proofPath(4, 4)
	req := proofRecord(t, &old, d, frame.Resume)
	q, params, err := readProof(req.Body[32:])
	s.mu.Lock()
	e := s.live[c.id]
	e.st.mu.Lock()
	at := e.proof.retryUntil
	before := e.proof.verify(e.st, d, c.id, q, params, at.Add(-time.Nanosecond))
	after := e.proof.verify(e.st, d, c.id, q, params, at)
	e.st.mu.Unlock()
	s.mu.Unlock()
	if err != nil || before != lostWelcome || after != invalidProof {
		t.Fatal("unbounded retry grace")
	}
	proofExchange(t, s, "one", d, req, &c)
	if s.ResumeReuses() != 0 {
		t.Fatal("lost response treated as theft")
	}
	last := proofPath(5, 5)
	active := proofExchange(t, s, "one", last, proofRecord(t, &old, last, frame.Resume), &c)
	proveLive(t, active, 5)
	if s.ResumeReuses() != 0 {
		t.Fatal("second lost WELCOME marked as theft")
	}
	if !e.proof.retryUntil.Equal(at) {
		t.Fatal("retry renewed the grace window")
	}
	final := proofPath(6, 6)
	proofExchange(t, s, "one", final, proofRecord(t, &old, final, frame.Resume), nil)
	if s.ResumeReuses() != 1 {
		t.Fatal("confirmed replacement did not retire the old token")
	}
}

func TestProofLostFirstWelcomeAtCapacity(t *testing.T) {
	s := NewServer(ServerConfig{Dial: dial, MaxSessions: 1, PerPrincipal: 1})
	defer s.Close()
	var opens atomic.Int32
	path := func(name string) Path {
		return Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			i := byte(opens.Add(1))
			if i <= 2 {
				b = &fault{Conn: b, lostWelcome: true, cut: frame.Header + 10}
			}
			go s.Serve(ctx, "one", proofConn{settingsConn{b}, i, true})
			return proofConn{settingsConn{a}, i, true}, nil
		}}
	}
	c, err := Connect(t.Context(), []Path{path("A"), path("B"), path("C")})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Stats().Epoch != 3 || !c.Stats().ProtectedResume || c.proof.startKey != nil || s.Counts()["one"] != 1 {
		t.Fatal("initial slot was not recovered")
	}
	addr, hits := echo(t)
	conn, err := c.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	roundTrip(t, conn, []byte("after lost initial WELCOME"))
	if hits.Load() != 1 {
		t.Fatal("duplicate origin")
	}
}

func TestProofOnlyOwnerCanRepeatEmptyStart(t *testing.T) {
	s := NewServer(ServerConfig{Dial: dial, PerPrincipal: 1})
	defer s.Close()
	var c clientProof
	a := proofPath(1, 1)
	start := proofRecord(t, &c, a, frame.Start)
	unconfirmed := c
	proofExchange(t, s, "one", a, start, &c)
	b := proofPath(2, 2)
	next := proofRecord(t, &unconfirmed, b, frame.Start)
	bad := next
	bad.Body = bytes.Clone(next.Body)
	bad.Body[32+44] ^= 1
	proofExchange(t, s, "one", b, bad, nil)
	conn := proofExchange(t, s, "one", b, next, &c)
	proveLive(t, conn, 2)
	d := proofPath(3, 3)
	proofExchange(t, s, "one", d, proofRecord(t, &unconfirmed, d, frame.Start), nil)
	proveLive(t, conn, 2)
}

func TestProofAtomicClaim(t *testing.T) {
	s := NewServer(ServerConfig{Dial: dial})
	defer s.Close()
	var c clientProof
	a := proofPath(1, 1)
	proofExchange(t, s, "one", a, proofRecord(t, &c, a, frame.Start), &c)
	var wg sync.WaitGroup
	var successes, rejected atomic.Int32
	for i := range 8 {
		l := proofPath(2, byte(i+2))
		req := proofRecord(t, &c, l, frame.Resume)
		conn := handshakePair(t, s, "one", l)
		wg.Go(func() {
			if err := handshakeCodec.Write(conn, req); err != nil {
				t.Error(err)
				return
			}
			reply, err := handshakeCodec.Read(conn)
			if err != nil {
				t.Error(err)
				return
			}
			if reply.Kind == frame.Welcome {
				successes.Add(1)
			}
			if reply.Kind == frame.Reject && reply.Pos == frame.Expired {
				rejected.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 || rejected.Load() != 7 || s.ResumeReuses() != 0 || s.Counts()["one"] != 1 {
		t.Fatal("non-atomic epoch election")
	}
}

func TestProofFraming(t *testing.T) {
	l := proofPath(1, 1)
	if !l.validBinding() {
		t.Fatal("binding")
	}
	l.binding = l.binding[:31]
	if l.validBinding() {
		t.Fatal("short binding")
	}
	l.binding = nil
	if l.validBinding() {
		t.Fatal("signed path without binding")
	}
	p := localSettings(0, true, true)
	for _, tag := range []byte{byte(tagToken), byte(tagProof)} {
		if _, err := parseSettings(append(p.appendTo(nil), 0, tag, 0, 0), true); err == nil {
			t.Fatal("accepted duplicate prefix")
		}
	}
	var c clientProof
	for i := 0; i <= 44; i++ {
		b := make([]byte, i)
		if _, _, err := readProof(b); err == nil {
			t.Fatal("bad proof prefix")
		}
		if _, err := c.welcome(l, b); err == nil {
			t.Fatal("bad token prefix")
		}
	}
}
