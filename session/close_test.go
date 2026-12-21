package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
	"slices"
)

func closePair(t *testing.T, idle time.Duration) (*Client, *Stream, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { b.Close() })
	srv := NewServer(ServerConfig{StreamIdleTimeout: idle, Dial: func(context.Context, string, string, string) (net.Conn, error) {
		return a, nil
	}})
	t.Cleanup(func() { srv.Close() })
	c, err := Connect(t.Context(), []Path{testPath(srv, "owner")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	conn, err := c.DialContext(t.Context(), "tcp", "example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	return c, conn.(*Stream), b
}

func TestF5CloseDrainsThroughResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, st, peer := closePair(t, 0)
		data := bytes.Repeat([]byte("mist"), Window/4)
		if _, err := io.Copy(st, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- st.Close() }()
		synctest.Wait()
		if _, err := st.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read during Close: %v", err)
		}
		if _, err := st.Write(data[:1]); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write during Close: %v", err)
		}
		// The exit has already read one DATA for its upload pump, but
		// net.Pipe guarantees that no byte has reached the origin yet.
		if len(done) != 0 || c.Stats().Buffered != len(data) {
			t.Fatalf("premature ACK or Close: %+v", c.Stats())
		}
		c.st.mu.Lock()
		old := c.st.link
		c.st.mu.Unlock()
		old.Close()
		synctest.Wait()
		if len(done) != 0 || c.Stats().Epoch != 2 || c.Stats().Buffered != len(data) {
			t.Fatalf("lost uncommitted bytes on RESUME: %+v", c.Stats())
		}
		got, err := io.ReadAll(peer)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("origin got %d/%d bytes, err=%v", len(got), len(data), err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if c.Stats().Streams != 0 || c.Stats().Buffered != 0 {
			t.Fatal(c.Stats())
		}
	})
}

func TestF5CloseBounds(t *testing.T) {
	for _, mode := range []string{"timeout", "deadline", "abort", "origin"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, st, peer := closePair(t, 0)
				if _, err := st.Write([]byte("pending")); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				start := time.Now()
				go func() { done <- st.Close() }()
				synctest.Wait()
				want, elapsed := os.ErrDeadlineExceeded, 5*time.Second
				switch mode {
				case "deadline":
					elapsed = 30 * time.Millisecond
					if err := st.SetWriteDeadline(start.Add(elapsed)); err != nil {
						t.Fatal(err)
					}
				case "abort":
					want, elapsed = net.ErrClosed, 0
					if err := st.Abort(); err != nil {
						t.Fatal(err)
					}
				case "origin":
					want, elapsed = ErrOrigin, 0
					peer.Close()
				}
				if err := <-done; !errors.Is(err, want) || time.Since(start) != elapsed {
					t.Fatalf("Close=%v after %v, want %v after %v", err, time.Since(start), want, elapsed)
				}
				synctest.Wait()
				if c.Stats().Streams != 0 {
					t.Fatal(c.Stats())
				}
				if mode != "origin" {
					if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
						t.Fatalf("origin not closed after cancel: %v", err)
					}
				}
			})
		})
	}
}

func TestF5CompletedReleasesWithoutClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, st, peer := closePair(t, 0)
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, err := peer.Write([]byte("reply")); err != nil {
			t.Fatal(err)
		}
		peer.Close()
		synctest.Wait()
		if c.Stats().Streams != 1 {
			t.Fatal("released unread half-closed stream")
		}
		got, err := io.ReadAll(st)
		if err != nil || string(got) != "reply" {
			t.Fatalf("reply=%q, err=%v", got, err)
		}
		synctest.Wait()
		if c.Stats().Streams != 0 {
			t.Fatal("retained completed stream", c.Stats())
		}
		if _, err := st.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("lost EOF after CLOSED: %v", err)
		}
	})
}

func TestF5IdleTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, st, peer := closePair(t, time.Second)
		time.Sleep(750 * time.Millisecond)
		if _, err := peer.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(750 * time.Millisecond)
		c.st.mu.Lock()
		old := c.st.link
		c.st.mu.Unlock()
		old.Close()
		synctest.Wait()
		if c.Stats().Streams != 1 || c.Stats().Epoch != 2 {
			t.Fatalf("lost active stream: %+v", c.Stats())
		}
		// RESUME and the retransmitted ACK are not payload progress.
		time.Sleep(300 * time.Millisecond)
		synctest.Wait()
		if c.Stats().Streams != 0 || !c.Stats().Connected {
			t.Fatal(c.Stats())
		}
		if _, err := st.Read(make([]byte, 1)); !errors.Is(err, ErrExpired) {
			t.Fatalf("idle stream: %v", err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("origin still open: %v", err)
		}
	})
}

func TestF5IdleBlockedOriginKeepsNeighbor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		srv := NewServer(ServerConfig{StreamIdleTimeout: time.Second, Dial: func(_ context.Context, _, _, addr string) (net.Conn, error) {
			if addr == "slow.test:80" {
				return a, nil
			}
			left, right := net.Pipe()
			go func() { defer right.Close(); io.Copy(right, right) }()
			return left, nil
		}})
		defer srv.Close()
		c, err := Connect(t.Context(), []Path{testPath(srv, "owner")})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		slow, err := c.DialContext(t.Context(), "tcp", "slow.test:80")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := slow.Write([]byte("blocked")); err != nil {
			t.Fatal(err)
		}
		fast, err := c.DialContext(t.Context(), "tcp", "echo.test:80")
		if err != nil {
			t.Fatal(err)
		}
		defer fast.Close()
		for range 3 {
			time.Sleep(400 * time.Millisecond)
			roundTrip(t, fast, []byte("alive"))
		}
		synctest.Wait()
		if !errors.Is(slow.Close(), ErrExpired) {
			t.Fatal("lost unacknowledged writes without reporting timeout")
		}
		if _, err := b.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("origin not closed: %v", err)
		}
		if stats := c.Stats(); stats.Streams != 1 || stats.Epoch != 1 || stats.Buffered != 0 {
			t.Fatal(stats)
		}
	})
}

func TestF5LegacyCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, st := flowFixture(t, true)
		s.exit = NewServer(ServerConfig{StreamIdleTimeout: -1, ResumeTTL: time.Second, Stall: time.Second})
		defer s.exit.Close()
		st.localFin, st.remoteFin, st.finSent = true, true, true
		s.finWritten(s.link, st.id)
		time.Sleep(750 * time.Millisecond)
		s.link = newLink(nil, 2)
		s.finWritten(s.link, st.id)
		time.Sleep(350 * time.Millisecond)
		synctest.Wait()
		if r, _ := s.next(s.link); r.Kind != frame.Reset || r.Pos != frame.Canceled {
			t.Fatalf("expected fallback RESET, got %+v", r)
		}
		// A peer withholding CLOSED cannot pin the slot forever.
		time.Sleep(1100 * time.Millisecond)
		synctest.Wait()
		if len(s.streams) != 0 || len(s.order) != 0 || st.cleanupTimer != nil {
			t.Fatal("unanswered RESET retained exit state")
		}
	})
}

func TestF5IdleDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, st, peer := closePair(t, -1)
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(16 * time.Minute)
		synctest.Wait()
		if c.Stats().Streams != 1 {
			t.Fatal("disabled timeout expired")
		}
		if _, err := peer.Write([]byte("late")); err != nil {
			t.Fatal(err)
		}
		peer.Close()
		got, err := io.ReadAll(st)
		if err != nil || string(got) != "late" {
			t.Fatalf("reply=%q, err=%v", got, err)
		}
		synctest.Wait()
		if c.Stats().Streams != 0 {
			t.Fatal("disabled timeout prevented completed-stream cleanup")
		}
	})
}

func TestF5LostClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, st := flowFixture(t, true)
		st.localFin, st.remoteFin, st.finSent = true, true, true
		st.consumed, st.received, st.wantAck = 32, 32, true
		s.finWritten(s.link, st.id)
		for _, epoch := range []uint64{1, 2} {
			if epoch == 2 {
				// RESET reached the exit, but its CLOSED was lost.
				s.link = nil
				if !s.attach(newLink(nil, 2), false) {
					t.Fatal("attach")
				}
			}
			if r, _ := s.next(s.link); r.Kind != frame.Ack || r.Pos != 32 {
				t.Fatalf("missing final ACK at epoch %d: %+v", epoch, r)
			}
			if r, _ := s.next(s.link); r.Kind != frame.Reset || r.Pos != frame.Canceled {
				t.Fatalf("missing RESET at epoch %d: %+v", epoch, r)
			}
		}
		if err := s.apply(s.link, frame.Record{Epoch: 2, Kind: frame.Closed, ID: st.id}); err != nil {
			t.Fatal(err)
		}
		if len(s.streams) != 0 {
			t.Fatal("stream retained")
		}
		if _, err := st.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("lost EOF: %v", err)
		}
	})
}

func TestF5CloseNeedsCurrentFIN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, st := flowFixture(t, true)
		done := make(chan error, 1)
		go func() { done <- st.Close() }()
		synctest.Wait()
		old := s.link
		if r, _ := s.next(old); r.Kind != frame.Fin {
			t.Fatal("expected FIN")
		}
		// The old writer returns after its replacement queued another FIN.
		s.link = newLink(nil, 2)
		s.epoch = 2
		s.finWritten(old, st.id)
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("retired FIN completed Close")
		}
		s.finWritten(s.link, st.id)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// After a peer RESET the slot is free here but not at the peer until it reads
// CLOSED. A new OPEN must not overtake that CLOSED.
func TestClosedGoesBeforeNextOpen(t *testing.T) {
	s, _ := flowFixture(t, false)
	defer s.cancel()
	for _, r := range []frame.Record{{Epoch: 1, Kind: frame.Ping, Pos: 7}, {Epoch: 1, Kind: frame.Reset, ID: 1, Pos: frame.Capacity}} {
		if err := s.apply(s.link, r); err != nil {
			t.Fatal(err)
		}
	}
	s.create(3, "tcp", "example.test:80", nil)
	var kinds []frame.Kind
	for range 3 {
		r, _ := s.next(s.link)
		kinds = append(kinds, r.Kind)
	}
	if !slices.Equal(kinds, []frame.Kind{frame.Pong, frame.Closed, frame.Open}) {
		t.Fatalf("order %v", kinds)
	}
}
