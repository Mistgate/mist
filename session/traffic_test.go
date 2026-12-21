package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/mistgate/mist/frame"
)

func TestTrafficAfterResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var up, down atomic.Int64
		srv := NewServer(ServerConfig{
			Dial: func(context.Context, string, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				go func() { defer b.Close(); io.Copy(b, b) }()
				return a, nil
			},
			Traffic: func(id string, u, d int64) {
				if id != "owner" {
					t.Errorf("traffic attributed to %q", id)
				}
				up.Add(u)
				down.Add(d)
			},
		})
		defer srv.Close()
		c, err := Connect(t.Context(), []Path{testPath(srv, "owner")})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		check := func(want int64) {
			t.Helper()
			synctest.Wait()
			if up.Load() != 10 || down.Load() != want {
				t.Fatalf("traffic up=%d down=%d, want 10/%d", up.Load(), down.Load(), want)
			}
		}
		if _, err := io.WriteString(conn, "0123456789"); err != nil {
			t.Fatal(err)
		}
		check(0) // The response is queued on the client but has not been read.
		if buffered := c.Stats().Buffered; buffered != 10 {
			t.Fatalf("buffered=%d, want 10", buffered)
		}
		read := func(want string) {
			t.Helper()
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != want {
				t.Fatalf("read %q, want %q, err=%v", buf, want, err)
			}
		}
		read("0123")
		check(4)
		c.st.mu.Lock()
		old := c.st.link
		c.st.mu.Unlock()
		old.Close()
		check(4) // RESUME reissues ACK(4) and replays the unacknowledged suffix.
		if st := c.Stats(); st.Epoch != 2 || !st.Connected {
			t.Fatal(st)
		}
		read("456")
		conn.Close()
		check(7) // ACK precedes RESET. The three unread bytes are discarded.

		// UDP counts a successful frame write without waiting for an ACK.
		udp, err := c.DialContext(t.Context(), "udp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		roundTrip(t, udp, []byte("hello"))
		synctest.Wait()
		if up.Load() != 15 || down.Load() != 12 {
			t.Fatalf("with UDP: up=%d down=%d, want 15/12", up.Load(), down.Load())
		}
	})
}

func TestTrafficFinalAck(t *testing.T) {
	for _, mode := range []string{"reset", "bye"} {
		t.Run(mode, func(t *testing.T) {
			s := newState(t.Context())
			defer s.cancel()
			s.link = newLink(nil, 1)
			for id := uint32(1); id <= 2; id++ {
				st := s.create(id, "tcp", "echo.test:443", nil)
				st.opened, st.openSent = true, true
				st.recv.Write([]byte("ab"))
				if _, err := st.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "reset" {
				s.streams[1].Abort()
				s.streams[2].Abort()
			} else {
				s.closing = true
			}
			seen := map[uint32]bool{}
			for range 2 {
				r, _ := s.next(s.link)
				if r.Kind != frame.Ack || r.Pos != 1 || seen[r.ID] {
					t.Fatalf("expected one ACK per stream before close, got %v", r)
				}
				seen[r.ID] = true
				if mode == "bye" {
					// A later read must not keep pushing BYE back.
					if _, err := s.streams[r.ID].Read(make([]byte, 1)); err != nil {
						t.Fatal(err)
					}
				}
			}
			want := frame.Bye
			if mode == "reset" {
				want = frame.Reset
			}
			if r, _ := s.next(s.link); r.Kind != want {
				t.Fatalf("got %v, want %v", r, want)
			}
		})
	}
}

func TestTrafficOnlyValidAck(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	var deltas []int64
	s.exit = NewServer(ServerConfig{Traffic: func(_ string, up, down int64) {
		if !s.mu.TryLock() {
			t.Fatal("Traffic ran under the session lock")
		}
		s.mu.Unlock()
		deltas = append(deltas, down)
	}})
	defer s.exit.Close()
	s.link = newLink(nil, 2)
	st := s.create(1, "tcp", "echo.test:443", nil)
	st.opened, st.openSent = true, true
	if _, err := st.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if data, _ := s.next(s.link); data.Kind != frame.Data || string(data.Body) != "abcd" {
		t.Fatal(data)
	}
	ack := func(l *link, pos uint64, want error) {
		t.Helper()
		err := s.apply(l, frame.Record{Kind: frame.Ack, Epoch: l.epoch, ID: 1, Pos: pos})
		if !errors.Is(err, want) {
			t.Fatalf("ACK(%d): %v, want %v", pos, err, want)
		}
	}
	ack(s.link, 1, nil)
	ack(s.link, 1, nil)
	ack(newLink(nil, 1), 2, net.ErrClosed)
	ack(s.link, 4, nil)
	ack(s.link, 5, nil)
	if st.reset != frame.Protocol {
		t.Fatal("invalid ACK did not reset its stream")
	}
	if len(deltas) != 2 || deltas[0] != 1 || deltas[1] != 3 {
		t.Fatalf("traffic deltas=%v, want [1 3]", deltas)
	}
}

func TestTrafficUDPWhileDisconnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var down atomic.Int64
		conn, service := net.Pipe()
		defer service.Close()
		srv := NewServer(ServerConfig{
			Dial: func(context.Context, string, string, string) (net.Conn, error) {
				return conn, nil
			},
			Traffic: func(_ string, _, d int64) { down.Add(d) },
		})
		defer srv.Close()
		s := newState(t.Context())
		defer s.stop(net.ErrClosed)
		s.exit = srv
		st := s.create(1, "udp", "echo.test:443", nil)
		go srv.bridge(st)
		// The service can still reply while the session awaits RESUME.
		if _, err := io.WriteString(service, "dropped"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if s.drops != 1 || down.Load() != 0 {
			t.Fatalf("drops=%d down=%d, want one drop and no charge", s.drops, down.Load())
		}
	})
}
