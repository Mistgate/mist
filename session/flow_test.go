package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
)

func flowFixture(t *testing.T, enabled bool) (*state, *Stream) {
	t.Helper()
	s := newState(t.Context())
	l := newLink(nil, 1)
	l.window, l.rtt = enabled, 100*time.Millisecond
	s.link, s.epoch = l, 1
	st := s.create(1, "tcp", "example.test:80", nil)
	st.opened, st.openSent = true, true
	return s, st
}

type windowPath struct{ net.Conn }

func (windowPath) MistWindow() bool { return true }

// A can have more than a v1 window outstanding at handoff. Drain this
// backlog over a legacy path and re-enable the extension on the third path.
func TestFlowMixedPathHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	body := make([]byte, 6<<20)
	for i := range body {
		body[i] = byte(i*133 + (i >> 11))
	}
	var dials atomic.Int32
	exit := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
		dials.Add(1)
		a, b := net.Pipe()
		go func() { defer b.Close(); b.Write(body) }()
		return a, nil
	}})
	defer exit.Close()
	path := func(name string, enabled bool) Path {
		return Path{Name: name, Open: func(c context.Context) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			if enabled {
				a, b = windowPath{a}, windowPath{b}
			}
			go exit.Serve(c, "fixture", b)
			return a, nil
		}}
	}
	c, err := Connect(ctx, []Path{path("A", true), path("B", false), path("C", true)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialContext(ctx, "tcp", "example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := make([]byte, len(body))
	read := func(b []byte) {
		t.Helper()
		if _, err := io.ReadFull(conn, b); err != nil {
			t.Fatal(err)
		}
	}
	cut := func(next string) {
		t.Helper()
		c.st.mu.Lock()
		l := c.st.link
		c.st.mu.Unlock()
		if l == nil {
			t.Fatal("unexpected disconnection")
		}
		l.Close()
		until(t, "path change to "+next, func() bool {
			v := c.Stats()
			return v.Connected && v.Path == next
		})
	}
	read(got[:1<<20])
	until(t, "no extended credit on A", func() bool { return c.Stats().Buffered > Window })
	cut("B")
	read(got[1<<20 : 4<<20])
	until(t, "legacy window did not fill", func() bool { return c.Stats().Buffered >= Window })
	if buffered := c.Stats().Buffered; buffered != Window {
		t.Fatalf("v1 path buffered %d bytes", buffered)
	}
	cut("C")
	read(got[4<<20 : 5<<20])
	until(t, "no extended credit on C", func() bool { return c.Stats().Buffered > Window })
	read(got[5<<20:])
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF || !bytes.Equal(body, got) || dials.Load() != 1 || c.Stats().Epoch != 3 {
		t.Fatalf("handoff integrity: EOF=%v dials=%d stats=%+v", err, dials.Load(), c.Stats())
	}
}

func TestFlowDemand(t *testing.T) {
	for _, tc := range []struct {
		name          string
		enabled, slow bool
	}{
		{"legacy", false, false},
		{"slow", true, true},
		{"fast", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, st := flowFixture(t, tc.enabled)
				defer s.cancel()
				for pos := 0; pos < Window; pos += frame.MaxData {
					if err := s.apply(s.link, frame.Record{Kind: frame.Data, Epoch: 1, ID: 1, Pos: uint64(pos), Body: make([]byte, frame.MaxData)}); err != nil {
						t.Fatal(err)
					}
				}
				if st.flow.rxSize != Window {
					t.Fatal("buffered but unread bytes earned credit")
				}
				if tc.slow {
					time.Sleep(500 * time.Millisecond)
				}
				if _, err := io.ReadFull(st, make([]byte, Window)); err != nil {
					t.Fatal(err)
				}
				if r := st.next(); r.Kind != frame.Ack || r.Pos != Window {
					t.Fatalf("expected consumption ACK, got %+v", r)
				}
				grant := st.next()
				if !tc.enabled || tc.slow {
					if grant.Kind != 0 || st.flow.rxSize != Window {
						t.Fatalf("unexpected credit: %+v", grant)
					}
					return
				}
				if grant.Kind != frame.Window || grant.Pos != 3*Window || st.flow.rxLimit != grant.Pos {
					t.Fatalf("expected doubled window, got %+v", grant)
				}
				for pos := Window; pos < 3*Window; pos += frame.MaxData {
					if err := st.incoming(frame.Record{Kind: frame.Data, Pos: uint64(pos), Body: make([]byte, frame.MaxData)}); err != nil {
						t.Fatal(err)
					}
				}
				if err := st.incoming(frame.Record{Kind: frame.Data, Pos: grant.Pos, Body: []byte{1}}); !errors.Is(err, frame.ErrFrame) {
					t.Fatal("accepted even one byte beyond credit")
				}
			})
		})
	}
}

func TestFlowCreditBounds(t *testing.T) {
	s, st := flowFixture(t, false)
	defer s.cancel()
	check := func(id uint32, pos uint64, want error) {
		t.Helper()
		r := frame.Record{Kind: frame.Window, ID: id, Pos: pos, Epoch: 1}
		var err error
		if !s.link.window {
			err = s.apply(s.link, r)
		} else {
			// Check the validator directly. At the session boundary the first
			// invalid grant now resets that stream, tested in TestStreamFaults.
			err = s.streams[id].incoming(r)
		}
		if !errors.Is(err, want) {
			t.Fatalf("WINDOW(%d, %d): %v, want %v", id, pos, err, want)
		}
	}
	check(1, MaxWindow, frame.ErrFrame)
	s.link.window = true
	check(1, 0, frame.ErrFrame)
	check(1, MaxWindow+1, frame.ErrFrame)
	check(1, math.MaxUint64, frame.ErrFrame)
	if _, err := st.Write([]byte("retained")); err != nil {
		t.Fatal(err)
	}
	check(1, MaxWindow, nil)
	check(1, MaxWindow, nil)
	check(1, MaxWindow-1, frame.ErrFrame)
	if st.base != 0 || string(queueSnapshot(&st.send)) != "retained" {
		t.Fatal("WINDOW incorrectly acknowledged queued data")
	}
	other := s.create(2, "tcp", "example.test:80", nil)
	other.opened = true
	check(2, 2*Window, nil)
	check(2, 2*Window+1, frame.ErrFrame)
	check(2, MaxWindow, frame.ErrFrame)
	if other.flow.txSize != 2*Window || s.room(false) != 0 {
		t.Fatal("overcommitted session")
	}
	st.Abort() // CLOSED may be lost even after the peer reallocates the credit.
	check(2, MaxWindow, nil)
	udp := s.create(3, "udp", "example.test:80", nil)
	udp.opened = true
	check(3, Window, frame.ErrFrame)
	other.consumed = math.MaxUint64 - 10
	other.flow.rxSize = 2 * Window
	other.queueGrant()
	if other.flow.grant != math.MaxUint64 {
		t.Fatal("grant wrapped around the end of the stream")
	}
}

func TestFlowReceiveBudget(t *testing.T) {
	s, first := flowFixture(t, true)
	defer s.cancel()
	other := s.create(2, "tcp", "example.test:80", nil)
	next := s.create(3, "tcp", "example.test:80", nil)
	grow := func(st *Stream) {
		st.beginSample()
		st.consumedBytes(st.flow.rxSize)
	}
	for range 6 {
		grow(first)
	}
	grow(other)
	grow(next)
	if first.flow.rxSize != MaxWindow || other.flow.rxSize != 2*Window || next.flow.rxSize != Window || s.room(true) != 0 {
		t.Fatal("receive budget was not shared across streams")
	}
	s.remove(first, net.ErrClosed)
	grow(next)
	if next.flow.rxSize != 2*Window {
		t.Fatal("closed stream retained its receive reservation")
	}
}

func TestFlowResumeOnLegacyPath(t *testing.T) {
	s, st := flowFixture(t, true)
	defer s.cancel()
	if err := st.acceptGrant(3 * Window); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{9}, 3*Window)
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	st.CloseWrite()
	st.flow.rxSize, st.flow.grant, st.flow.rxLimit = 2*Window, 4*Window, 3*Window
	previous := s.link
	s.link = nil // end of the first epoch
	if !s.attach(newLink(nil, 2), false) || st.flow.grant != 0 || st.flow.rxLimit != 0 {
		t.Fatal("path retained stale credit")
	}
	if err := s.apply(previous, frame.Record{Epoch: 1, Kind: frame.Window, ID: 1, Pos: MaxWindow}); err == nil {
		t.Fatal("stale WINDOW accepted")
	}
	if r, _ := s.next(s.link); r.Kind != frame.Open {
		t.Fatalf("expected replay of OPEN, got %v", r.Kind)
	}
	var got []byte
	for i := 1; i <= 3; i++ {
		for len(got) < i*Window {
			r := st.next()
			if r.Kind != frame.Data || r.Pos != uint64(len(got)) || len(r.Body) == 0 {
				t.Fatalf("missing replay data at %d: %v", len(got), r.Kind)
			}
			got = append(got, r.Body...)
		}
		if i < 3 {
			if r := st.next(); r.Kind != 0 {
				t.Fatalf("crossed v1 credit or sent early FIN: %v", r.Kind)
			}
		}
		if err := st.incoming(frame.Record{Kind: frame.Ack, Pos: uint64(len(got))}); err != nil {
			t.Fatal(err)
		}
	}
	if fin := st.next(); fin.Kind != frame.Fin || fin.Pos != uint64(len(payload)) || !bytes.Equal(got, payload) {
		t.Fatal("lost replay bytes or FIN")
	}
}
