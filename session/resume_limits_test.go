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

// A full session reannounces OPEN and ACK for every stream. Half-closed
// streams also repeat FIN. All must survive the same handoff as the busy one.
func TestControlBudgetFullSessionHandoffs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials, attempts atomic.Int32
		srv := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		}})
		defer srv.Close()
		path := func(name string) Path {
			return Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				a, b := net.Pipe()
				n := byte(attempts.Add(1))
				go srv.Serve(ctx, "device", proofConn{settingsConn{b}, n, true})
				return proofConn{settingsConn{a}, n, true}, nil
			}}
		}
		c, err := ConnectWith(t.Context(), []Path{path("A"), path("B")}, Options{FailbackDelay: -1})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var busy net.Conn
		for i := range DefaultMaxStreams {
			conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
			if err != nil {
				t.Fatal(err)
			}
			roundTrip(t, conn, []byte{byte(i)})
			if i == 0 {
				busy = conn
			} else if err := conn.(*Stream).CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		const cuts = 24
		for i := 1; i <= cuts; i++ {
			// Two bursts of twelve cuts with a healthy interval between
			// them. No credit from machine speed or test scheduling.
			if i == 13 {
				time.Sleep(1100 * time.Millisecond)
			}
			c.st.mu.Lock()
			old := c.st.link
			c.st.mu.Unlock()
			old.Close()
			synctest.Wait()
			info := c.Stats()
			if !info.Connected || !info.ProtectedResume || info.Epoch != uint64(i+1) || info.Switches != uint64(i) ||
				info.Streams != DefaultMaxStreams || dials.Load() != DefaultMaxStreams || attempts.Load() != int32(i+1) {
				t.Fatalf("cut %d: attempts=%d dials=%d stats=%+v", i, attempts.Load(), dials.Load(), info)
			}
			roundTrip(t, busy, []byte{byte(i), 0xff})
			synctest.Wait()
		}
	})
}

// Exercise the server receive path without a dial per test case. Use
// five retained streams to cross the four-stream billing boundary.
func TestControlBudgetExactReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Limits: Limits{ControlRate: 1, ControlBurst: 2}})
		defer srv.Close()
		target, err := frame.Target("tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		retained := func(owner string, count int) *state {
			t.Helper()
			s := newState(t.Context())
			s.owner, s.exit = owner, srv
			s.params, s.epoch = localSettings(0, true, true), 1
			for i := 1; i <= count; i++ {
				st := s.create(uint32(i), "tcp", "echo.test:443", target)
				st.opened, st.remoteFin = true, true
				st.base, st.sentHigh, st.received = 5, 5, 10
				st.flow.txSize = 3 * s.params.base()
				st.flow.txLimit = st.base + uint64(st.flow.txSize)
				s.high = st.id
			}
			l := newLink(nil, 2)
			l.params, l.window = s.params, true
			if !s.attach(l, false) {
				t.Fatal("resume")
			}
			return s
		}
		s := retained("device", 5)
		defer s.cancel()
		open := frame.Record{Kind: frame.Open, Body: target, Epoch: 2, ID: 1}
		ack := frame.Record{Kind: frame.Ack, Pos: 5, Epoch: 2, ID: 1}
		fin := frame.Record{Kind: frame.Fin, Pos: 10, Epoch: 2, ID: 1}
		check := func(r frame.Record, want error) {
			t.Helper()
			if err := s.apply(s.link, r); !errors.Is(err, want) {
				t.Fatalf("kind %v id %d: %v, want %v", r.Kind, r.ID, err, want)
			}
		}
		for id := uint32(1); id <= 4; id++ {
			for _, r := range []frame.Record{open, ack, fin} {
				r.ID = id
				check(r, nil)
			}
		}
		// The first OPEN pays for the whole replay. Even with no
		// tokens left, a fresh WINDOW below the previous path's
		// high-water mark must still work.
		grant := uint64(2*s.params.base() + 5)
		check(frame.Record{Kind: frame.Window, Epoch: 2, ID: 1, Pos: grant}, nil)
		if got := s.streams[1].flow.txLimit; got != grant {
			t.Fatalf("credit: %d", got)
		}
		check(frame.Record{Kind: frame.Window, Epoch: 2, ID: 1, Pos: grant + 1}, ErrCapacity)
		for _, r := range []frame.Record{open, ack, fin} {
			check(r, ErrCapacity)
		}
		// Unspent rights on stream 5 cannot be borrowed by another
		// stream, used to change target or reused after ACK progress.
		wrong, err := frame.Target("tcp", "other.test:443")
		if err != nil {
			t.Fatal(err)
		}
		check(frame.Record{Kind: frame.Open, Epoch: 2, ID: 5, Body: wrong}, ErrCapacity)
		check(frame.Record{Kind: frame.Open, Epoch: 2, ID: 6, Body: target}, ErrCapacity)
		check(frame.Record{Kind: frame.Fin, Epoch: 2, ID: 5, Pos: 11}, ErrCapacity)
		st := s.streams[5]
		st.sentHigh++
		st.send.Write([]byte{1})
		advance := frame.Record{Kind: frame.Ack, Epoch: 2, ID: 5, Pos: 6}
		check(advance, nil)
		check(advance, ErrCapacity)

		// If a configured burst cannot fit the batch, retain per-frame
		// charging. Even the first OPEN must work with a small limit.
		small := retained("small", 9)
		defer small.cancel()
		if err := small.apply(small.link, open); err != nil {
			t.Fatal(err)
		}
		if err := small.apply(small.link, ack); err != nil {
			t.Fatal(err)
		}
		if err := small.apply(small.link, fin); !errors.Is(err, ErrCapacity) {
			t.Fatalf("small burst bypassed: %v", err)
		}

		// A second session of the same device cannot mint more tokens.
		peer := retained("device", 5)
		defer peer.cancel()
		for i := 0; i <= 2; i++ {
			err := peer.apply(peer.link, open)
			if i == 2 {
				if err != nil {
					t.Fatal("failed batch consumed credits:", err)
				}
				break
			}
			if !errors.Is(err, ErrCapacity) {
				t.Fatalf("refill %d: %v", i, err)
			}
			// A failed path is discarded, the same streams replay again.
			peer.link = nil
			next := newLink(nil, open.Epoch+1)
			next.params, next.window = peer.params, true
			if !peer.attach(next, false) {
				t.Fatal("attach")
			}
			open.Epoch = next.epoch
			time.Sleep(time.Second)
		}
	})
}
