package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
)

func TestDialLimitsAcrossSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		srv := NewServer(ServerConfig{Limits: Limits{DialRate: 2, DialBurst: 2}, Dial: func(context.Context, string, string, string) (net.Conn, error) {
			calls.Add(1)
			return nil, ErrRefused
		}})
		defer srv.Close()
		open := func(owner string) *Client {
			t.Helper()
			c, err := Connect(t.Context(), []Path{testPath(srv, owner)})
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		check := func(c *Client, want error, n int32) {
			t.Helper()
			_, err := c.DialContext(t.Context(), "tcp", "example.test:80")
			if !errors.Is(err, want) || calls.Load() != n {
				t.Fatalf("dial: %v, %d; want %v, %d", err, calls.Load(), want, n)
			}
		}
		first := open("one")
		check(first, ErrRefused, 1)
		check(first, ErrRefused, 2)
		check(first, ErrCapacity, 2)
		first.Close()
		second := open("one")
		defer second.Close()
		check(second, ErrCapacity, 2)
		peer := open("other")
		defer peer.Close()
		check(peer, ErrRefused, 3)
		time.Sleep(500 * time.Millisecond)
		check(second, ErrRefused, 4)
		check(second, ErrCapacity, 4)
	})
}

func TestControlBudgetAndResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Dial: dial, Limits: Limits{ControlRate: 1, ControlBurst: 2}})
		defer srv.Close()
		attach := func(owner string) *state {
			s := newState(t.Context())
			s.exit = srv
			s.owner = owner
			l := newLink(nil, 1)
			l.params = localSettings(16, true, true)
			if !s.attach(l, true) {
				t.Fatal("attach")
			}
			return s
		}
		s := attach("one")
		defer s.cancel()
		other := attach("other")
		defer other.cancel()
		l := s.link
		for _, req := range []frame.Record{{Kind: frame.Ping, Epoch: 1, Pos: 2}, {Kind: frame.Reset, ID: 77, Epoch: 1, Pos: frame.Canceled}} {
			if err := s.apply(l, req); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.apply(l, frame.Record{Kind: frame.Optional, Epoch: 1}); !errors.Is(err, ErrCapacity) {
			t.Fatal(err)
		}
		if len(l.pending) != 2 {
			t.Fatal("response generated above limit")
		}
		if err := other.apply(other.link, frame.Record{Kind: frame.Ping, Epoch: 1}); err != nil {
			t.Fatal("peer throttled")
		}
		// Limit lives on the server, not on the current link.
		resumed := newLink(nil, 2)
		resumed.params = l.params
		s.link = nil
		if !s.attach(resumed, false) {
			t.Fatal("resume")
		}
		if err := s.apply(resumed, frame.Record{Kind: frame.Ping, Epoch: 2}); !errors.Is(err, ErrCapacity) {
			t.Fatal("budget reset on resume")
		}
		time.Sleep(time.Second)
		if err := s.apply(resumed, frame.Record{Kind: frame.Ping, Epoch: 2}); err != nil {
			t.Fatal(err)
		}
		if err := s.apply(resumed, frame.Record{Kind: frame.Bye, Epoch: 2}); err == nil || s.ctx.Err() == nil {
			t.Fatal("BYE must retire even at limit")
		}
	})
}

func TestSessionGroupReservationAndDetachedCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Dial: dial, MaxSessions: 4, Limits: Limits{
			Group: func(s string) string { return s[:1] }, PerGroup: 2, Reserved: 1, MaxDetached: 2, DetachedPerGroup: 1,
		}})
		defer srv.Close()
		path := func(owner string, id byte, epoch uint64, want uint64) net.Conn {
			t.Helper()
			a, b := net.Pipe()
			go srv.Serve(t.Context(), owner, b)
			body := make([]byte, 32)
			body[0] = id
			k := frame.Start
			if epoch > 1 {
				k = frame.Resume
			}
			if err := frame.Write(a, frame.Record{Kind: k, Epoch: epoch, Body: body}); err != nil {
				t.Fatal(err)
			}
			reply, err := frame.Read(a)
			if err != nil || reply.Pos != want || want > 0 && reply.Kind != frame.Reject || want == 0 && reply.Kind != frame.Welcome {
				t.Fatalf("%s/%d: %+v %v, want %d", owner, id, reply, err, want)
			}
			if want > 0 {
				a.Close()
			}
			return a
		}
		a1 := path("a1", 1, 1, 0)
		a2 := path("a2", 2, 1, 0)
		path("a3", 3, 1, frame.Capacity)
		b := path("b", 4, 1, 0)
		path("b", 5, 1, frame.Capacity)
		c := path("c", 6, 1, 0)
		path("d", 7, 1, frame.Capacity)
		a1.Close()
		synctest.Wait()
		// Rejoining needs no extra slot.
		a1 = path("a1", 1, 2, 0)
		a1.Close()
		synctest.Wait()
		a2.Close()
		synctest.Wait()
		path("a2", 2, 2, frame.Expired)
		b.Close()
		synctest.Wait()
		c.Close()
		synctest.Wait()
		path("c", 6, 2, frame.Expired)
		if n := srv.Counts(); len(n) != 2 || n["a1"] != 1 || n["b"] != 1 {
			t.Fatalf("detached state: %v", n)
		}
		a1 = path("a1", 1, 3, 0)
		if err := frame.Write(a1, frame.Record{Kind: frame.Bye, Epoch: 3}); err != nil {
			t.Fatal(err)
		}
		a1.Close()
		synctest.Wait()
		if srv.Counts()["a1"] != 0 {
			t.Fatal("BYE retained slot")
		}
		time.Sleep(21 * time.Second)
		if len(srv.Counts()) != 0 {
			t.Fatal("orphan timer leaked")
		}
	})
}

// Credit that grows by a byte at a time is control work, not progress.
func TestTinyWindowStepsSpendControlBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Dial: dial, Limits: Limits{ControlRate: 1, ControlBurst: 2}})
		defer srv.Close()
		grants := func(owner string, step uint64, n int) error {
			s := newState(t.Context())
			defer s.cancel()
			s.exit, s.owner = srv, owner
			l := newLink(nil, 1)
			l.params, l.window = localSettings(16, true, true), true
			if !s.attach(l, true) {
				t.Fatal("attach")
			}
			st := s.create(1, "tcp", "example.test:80", nil)
			st.opened, st.openSent = true, true
			if step == 0 {
				step = uint64(s.params.base() / 4)
			}
			for i := 1; i <= n; i++ {
				if err := s.apply(l, frame.Record{Kind: frame.Window, ID: 1, Epoch: 1, Pos: uint64(i) * step}); err != nil {
					return err
				}
			}
			return nil
		}
		if err := grants("tiny", 1, 3); !errors.Is(err, ErrCapacity) {
			t.Fatalf("tiny steps were free: %v", err)
		}
		if err := grants("honest", 0, 5); err != nil {
			t.Fatalf("real grants throttled: %v", err)
		}
	})
}

func discardServer(streams int, limits Limits) *Server {
	limits.Group = func(owner string) string { return owner[:1] }
	return NewServer(ServerConfig{MaxStreams: streams, Limits: limits, Dial: func(context.Context, string, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(io.Discard, b) }()
		return a, nil
	}})
}

func connectAs(t *testing.T, srv *Server, owner string, streams int) *Client {
	t.Helper()
	c, err := ConnectWith(t.Context(), []Path{{Name: "A", Open: func(context.Context) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go srv.Serve(context.Background(), owner, settingsConn{b})
		return settingsConn{a}, nil
	}}}, Options{Stall: time.Hour, MaxStreams: streams})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// openAll opens streams until one is refused and returns the last one.
func openAll(t *testing.T, c *Client, want int) (last net.Conn) {
	t.Helper()
	for n := 0; ; n++ {
		conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
		if err == nil {
			last = conn
			continue
		}
		if !errors.Is(err, ErrCapacity) || n != want {
			t.Fatalf("opened %d, want %d: %v", n, want, err)
		}
		return last
	}
}

func closeAll(t *testing.T, srv *Server, clients ...*Client) {
	t.Helper()
	for _, c := range clients {
		c.Close()
	}
	synctest.Wait()
	if c := &srv.streams; len(c.device)+len(c.groups)+len(c.groupExtra)+c.extra != 0 {
		t.Fatalf("leaked places: %v, %v, %v, %d", c.device, c.groups, c.groupExtra, c.extra)
	}
}

// A larger session must not multiply what one device or account can hold.
func TestStreamsPerDevice(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := discardServer(4, Limits{Streams: 6, StreamsPerGroup: 9})
		defer srv.Close()
		first, second := connectAs(t, srv, "a1", 0), connectAs(t, srv, "a1", 0)
		sibling, other := connectAs(t, srv, "a2", 0), connectAs(t, srv, "b1", 0)
		conn := openAll(t, first, 4)
		openAll(t, second, 2)
		openAll(t, sibling, 3)
		openAll(t, other, 4)

		conn.Close()
		synctest.Wait()
		openAll(t, second, 1)
		openAll(t, sibling, 0)

		// A closed session returns every place it held.
		first.Close()
		synctest.Wait()
		openAll(t, second, 1)
		openAll(t, sibling, 1)
		closeAll(t, srv, second, sibling, other)
	})
}

// Large sessions share a pool. One account gets half of it, and an ordinary
// session has its 64 streams also when the pool is empty.
func TestExtraStreamsAreShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := discardServer(256, Limits{ExtraStreams: 100})
		defer srv.Close()
		first, sibling := connectAs(t, srv, "a1", 256), connectAs(t, srv, "a2", 256)
		other, late := connectAs(t, srv, "b1", 256), connectAs(t, srv, "c1", 256)
		ordinary := connectAs(t, srv, "d1", 0)
		conn := openAll(t, first, 64+50)
		openAll(t, sibling, 64)
		openAll(t, other, 64+50)
		openAll(t, late, 64)
		openAll(t, ordinary, 64)

		// Refusals do not use up the dial budget of the device.
		for range 600 {
			openAll(t, sibling, 0)
		}

		conn.Close()
		synctest.Wait()
		openAll(t, sibling, 1)
		other.Close()
		synctest.Wait()
		openAll(t, late, 50)
		closeAll(t, srv, first, sibling, late, ordinary)
	})
}
