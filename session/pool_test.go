package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func echoServer(streams int, limits Limits) *Server {
	return NewServer(ServerConfig{MaxStreams: streams, Limits: limits, Dial: func(context.Context, string, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}})
}

// poolFill opens n streams at once and requires every one to succeed.
func poolFill(t *testing.T, p *Pool, n int) []net.Conn {
	t.Helper()
	conns, errs := make([]net.Conn, n), make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { conns[i], errs[i] = p.DialContext(t.Context(), "tcp", "echo.test:443") })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	return conns
}

func poolRefused(t *testing.T, p *Pool) {
	t.Helper()
	if conn, err := p.DialContext(t.Context(), "tcp", "echo.test:443"); !errors.Is(err, ErrCapacity) {
		t.Fatalf("got %v, %v, want ErrCapacity", conn, err)
	}
}

func poolStreams(t *testing.T, p *Pool, want ...int) {
	t.Helper()
	synctest.Wait()
	all := p.Sessions()
	got := make([]int, len(all))
	ok := len(all) == len(want)
	for i, s := range all {
		got[i] = s.Streams
		ok = ok && got[i] == want[i]
	}
	if !ok {
		t.Fatalf("streams per session %v, want %v", got, want)
	}
}

func echoAll(t *testing.T, conns []net.Conn) {
	t.Helper()
	for i, conn := range conns {
		roundTrip(t, conn, []byte{byte(i), byte(i >> 8)})
	}
}

func TestPoolOpensSecondSessionOnlyWhenFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(MaxStreamLimit, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", MaxStreamLimit))
		defer p.Close()
		conns := poolFill(t, p, 256)
		poolStreams(t, p, 256)
		conns = append(conns, poolFill(t, p, 44)...)
		poolStreams(t, p, 256, 44)
		if n := srv.Counts()["device"]; n != 2 {
			t.Fatalf("%d sessions on the exit", n)
		}
		echoAll(t, conns)

		// A free place in the first session is taken before the second.
		conns[0].(*Stream).Abort()
		synctest.Wait()
		conns[0] = poolFill(t, p, 1)[0]
		poolStreams(t, p, 256, 44)

		// The extra session goes a while after its last stream.
		for _, conn := range conns[256:] {
			conn.(*Stream).Abort()
		}
		poolStreams(t, p, 256, 0)
		time.Sleep(poolQuietChecks * poolCheck / 2)
		poolStreams(t, p, 256, 0)
		time.Sleep(poolQuietChecks * poolCheck)
		poolStreams(t, p, 256)
		if n := srv.Counts()["device"]; n != 1 {
			t.Fatalf("%d sessions on the exit", n)
		}
		echoAll(t, conns[:256])
		poolFill(t, p, 1)
		poolStreams(t, p, 256, 1)
	})
}

// The minute without streams is one minute, not the sum of several pauses.
func TestPoolCountsQuietFromLastStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		defer p.Close()
		poolFill(t, p, 4)
		for range 4 {
			conn := poolFill(t, p, 1)[0]
			time.Sleep(poolCheck + time.Second) // not at the same instant as a check
			conn.(*Stream).Abort()
			time.Sleep((poolQuietChecks - 1) * poolCheck)
			poolStreams(t, p, 4, 0)
		}
	})
}

// Streams that come and go between two checks count as use.
func TestPoolKeepsSessionOfShortStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		defer p.Close()
		poolFill(t, p, 4)
		poolFill(t, p, 1)[0].(*Stream).Abort()
		time.Sleep(time.Second)
		p.mu.Lock()
		extra := p.clients[1]
		p.mu.Unlock()
		for range 60 {
			conn := poolFill(t, p, 1)[0]
			time.Sleep(200 * time.Millisecond)
			conn.(*Stream).Abort()
			time.Sleep(4800 * time.Millisecond)
		}
		select {
		case <-extra.done:
			t.Fatal("a session in use was closed")
		default:
		}
	})
}

type stuckConn struct {
	settingsConn
	stuck  *atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (c *stuckConn) Write(b []byte) (int, error) {
	if c.stuck.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.settingsConn.Write(b)
}

func (c *stuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.settingsConn.Close()
}

// While an extra session says BYE, the next one waits: the client never holds
// three at once.
func TestPoolWaitsForRetiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		var opens atomic.Int32
		var stuck atomic.Bool
		first, err := ConnectWith(t.Context(), []Path{{Name: "A", Open: func(context.Context) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			go srv.Serve(context.Background(), "device", settingsConn{b})
			if opens.Add(1) == 2 {
				return &stuckConn{settingsConn: settingsConn{a}, stuck: &stuck, closed: make(chan struct{})}, nil
			}
			return settingsConn{a}, nil
		}}}, Options{Stall: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		p := NewPool(first)
		defer p.Close()
		poolFill(t, p, 4)
		poolFill(t, p, 1)[0].(*Stream).Abort()
		time.Sleep(time.Second)
		p.mu.Lock()
		extra := p.clients[1]
		p.mu.Unlock()
		stuck.Store(true)
		time.Sleep((poolQuietChecks+1)*poolCheck - 900*time.Millisecond)
		if !extra.over() {
			t.Fatal("the extra session is not retired")
		}
		poolFill(t, p, 1)
		select {
		case <-extra.done:
		default:
			t.Fatal("another session opened before the retired one was gone")
		}
	})
}

func TestPoolStopsAtItsMaximum(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		defer p.Close()
		poolFill(t, p, 8)
		poolStreams(t, p, 4, 4)
		poolRefused(t, p)
		poolStreams(t, p, 4, 4)
	})
}

// The exit is short of streams, not the session. Another one would only take
// more from it.
func TestPoolDoesNotGrowOnRefusalByExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{Streams: 3})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		defer p.Close()
		poolFill(t, p, 3)
		poolRefused(t, p)
		poolStreams(t, p, 3)
	})
}

// Above 64 streams a session draws on the reserve of the exit. That being empty
// is no reason for another session, but one that is open still has its first 64.
func TestPoolWithEmptyReserve(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(MaxStreamLimit, Limits{ExtraStreams: 2 * (MaxStreamLimit - DefaultMaxStreams), Streams: MaxStreamLimit + 3})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", MaxStreamLimit))
		defer p.Close()
		conns := poolFill(t, p, MaxStreamLimit-1)
		srv.streams.mu.Lock()
		srv.cfg.Limits.ExtraStreams = 1
		srv.streams.mu.Unlock()
		poolRefused(t, p)
		poolStreams(t, p, MaxStreamLimit-1)

		srv.streams.mu.Lock()
		srv.cfg.Limits.ExtraStreams = 2 * MaxStreamLimit
		srv.streams.mu.Unlock()
		conns = append(conns, poolFill(t, p, 2)...)
		poolStreams(t, p, MaxStreamLimit, 1)
		srv.streams.mu.Lock()
		srv.cfg.Limits.ExtraStreams = 1
		srv.streams.mu.Unlock()
		conns[0].(*Stream).Abort()
		synctest.Wait()
		poolFill(t, p, 1)
		poolStreams(t, p, MaxStreamLimit-1, 2)
	})
}

// A device at its cap on the exit spends one refused stream per dial, however
// many sessions have room.
func TestPoolAsksOnceAtDeviceCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{Streams: 5})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		defer p.Close()
		conns := poolFill(t, p, 4)
		poolFill(t, p, 1)
		third := connectAs(t, srv, "device", 0)
		defer third.Close()
		conns[0].(*Stream).Abort()
		synctest.Wait()
		if _, err := third.DialContext(t.Context(), "tcp", "echo.test:443"); err != nil {
			t.Fatal(err)
		}
		before := p.clients[1].st.high
		poolRefused(t, p)
		if n := p.clients[1].st.high - before; n != 0 {
			t.Fatalf("%d more streams refused", n)
		}
	})
}

func TestPoolSurvivesLossOfExtraSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		defer p.Close()
		conns := poolFill(t, p, 4)
		lost := poolFill(t, p, 2)
		time.Sleep(poolRetry)
		cut := func() {
			p.mu.Lock()
			extra := p.clients[1]
			p.mu.Unlock()
			extra.st.stop(ErrExpired)
		}
		cut()
		if _, err := lost[0].Read(make([]byte, 1)); err == nil {
			t.Fatal("stream outlived its session")
		}
		echoAll(t, conns)
		echoAll(t, poolFill(t, p, 1))
		poolStreams(t, p, 4, 1)

		// One that ends right after it began is not replaced at once.
		cut()
		poolRefused(t, p)
		time.Sleep(poolRetry)
		echoAll(t, poolFill(t, p, 1))
		select {
		case <-p.Done():
			t.Fatal("pool ended with an extra session")
		default:
		}
	})
}

func TestPoolPausesAfterFailedSession(t *testing.T) {
	t.Run("time", func(t *testing.T) { poolPause(t, func(*Pool) { time.Sleep(poolRetry) }) })
	t.Run("network", func(t *testing.T) { poolPause(t, (*Pool).NetworkChanged) })
}

func poolPause(t *testing.T, end func(*Pool)) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		var mu sync.Mutex
		opens, broken := 0, false
		first, err := ConnectWith(t.Context(), []Path{{Name: "A", Open: func(context.Context) (io.ReadWriteCloser, error) {
			mu.Lock()
			defer mu.Unlock()
			opens++
			if broken {
				return nil, ErrRefused
			}
			a, b := net.Pipe()
			go srv.Serve(context.Background(), "device", settingsConn{b})
			return settingsConn{a}, nil
		}}}, Options{Stall: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		set := func(value bool) int {
			mu.Lock()
			defer mu.Unlock()
			broken = value
			return opens
		}
		p := NewPool(first)
		defer p.Close()
		conns := poolFill(t, p, 4)
		set(true)
		poolRefused(t, p)
		tried := set(false)
		for range 100 {
			poolRefused(t, p)
		}
		if n := set(false); n != tried {
			t.Fatalf("%d more openings right after a failure", n-tried)
		}
		end(p)
		poolFill(t, p, 1)
		poolStreams(t, p, 4, 1)
		echoAll(t, conns)
	})
}

// Streams asked for at the very moment the extra session retires must work.
func TestPoolDialDuringRetirement(t *testing.T) {
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			srv := echoServer(4, Limits{})
			defer srv.Close()
			p := NewPool(connectAs(t, srv, "device", 0))
			defer p.Close()
			poolFill(t, p, 4)
			poolFill(t, p, 1)[0].(*Stream).Abort()
			// This timer and the last check fire at the same instant.
			time.Sleep((poolQuietChecks + 1) * poolCheck)
			echoAll(t, poolFill(t, p, 3))
		})
	}
}

// The first session loses its path while another one is being opened. The
// attempt gives up at once: both draw on one handshake budget.
func TestPoolYieldsHandshakesToFirstSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		var mu sync.Mutex
		broken := false
		set := func(value bool) { mu.Lock(); broken = value; mu.Unlock() }
		first, err := ConnectWith(t.Context(), []Path{{Name: "A", Open: func(context.Context) (io.ReadWriteCloser, error) {
			mu.Lock()
			defer mu.Unlock()
			if broken {
				return nil, io.ErrUnexpectedEOF
			}
			a, b := net.Pipe()
			go srv.Serve(context.Background(), "device", settingsConn{b})
			return settingsConn{a}, nil
		}}}, Options{Stall: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		p := NewPool(first)
		defer p.Close()
		conns := poolFill(t, p, 4)
		set(true)
		refused := make(chan time.Duration)
		go func() {
			started := time.Now()
			_, err := p.DialContext(t.Context(), "tcp", "echo.test:443")
			if !errors.Is(err, ErrCapacity) {
				t.Errorf("got %v, want ErrCapacity", err)
			}
			refused <- time.Since(started)
		}()
		time.Sleep(time.Second)
		first.st.mu.Lock()
		l := first.st.link
		first.st.mu.Unlock()
		l.Close()
		if d := <-refused; d > time.Second+2*poolYield {
			t.Errorf("the attempt went on for %v", d)
		}
		set(false)
		echoAll(t, conns)
	})
}

func TestPoolCloseGivesUpOpening(t *testing.T) {
	t.Run("stuck", func(t *testing.T) { poolCloseOpening(t, time.Hour) })
	// It succeeds before it can be given up.
	t.Run("late", func(t *testing.T) { poolCloseOpening(t, poolYield/2) })
}

func poolCloseOpening(t *testing.T, delay time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		var opens atomic.Int32
		first, err := ConnectWith(t.Context(), []Path{{Name: "A", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if opens.Add(1) > 1 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			a, b := net.Pipe()
			go srv.Serve(context.Background(), "device", settingsConn{b})
			return settingsConn{a}, nil
		}}}, Options{Stall: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		p := NewPool(first)
		poolFill(t, p, 4)
		dialed := make(chan error, 1)
		go func() {
			_, err := p.DialContext(t.Context(), "tcp", "echo.test:443")
			dialed <- err
		}()
		synctest.Wait()
		started := time.Now()
		p.Close()
		if d := time.Since(started); d > time.Second {
			t.Errorf("Close took %v", d)
		}
		if err := <-dialed; err == nil {
			t.Error("dial after Close")
		}
	})
}

// The end of the first session still lets the extra one say BYE.
func TestPoolEndsWithFirstSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		poolFill(t, p, 6)
		p.first.st.stop(ErrExpired)
		<-p.Done()
		synctest.Wait()
		// The first one said nothing and waits for ResumeTTL.
		if n := srv.Counts()["device"]; n != 1 {
			t.Fatalf("%d sessions on the exit, want 1", n)
		}
		p.Close()
	})
}

func TestPoolCloseLeavesNothingOnExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0))
		poolFill(t, p, 6)
		clients := p.clients
		p.Close()
		for i, c := range clients {
			select {
			case <-c.done:
			default:
				t.Errorf("session %d outlived Close", i)
			}
		}
		synctest.Wait()
		if n := srv.Counts()["device"]; n != 0 {
			t.Fatalf("%d sessions left on the exit", n)
		}
		<-p.Done()
		if _, err := p.DialContext(t.Context(), "tcp", "echo.test:443"); err == nil {
			t.Fatal("dial after Close")
		}
	})
}
