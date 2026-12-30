package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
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
		p := NewPool(connectAs(t, srv, "device", MaxStreamLimit), 2)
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

func TestPoolStopsAtItsMaximum(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0), 3)
		defer p.Close()
		poolFill(t, p, 12)
		poolStreams(t, p, 4, 4, 4)
		poolRefused(t, p)
		poolStreams(t, p, 4, 4, 4)
	})
}

// The exit is short of streams, not the session. Another one would only take
// more from it.
func TestPoolDoesNotGrowOnRefusalByExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{Streams: 3})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0), 2)
		defer p.Close()
		poolFill(t, p, 3)
		poolRefused(t, p)
		poolStreams(t, p, 3)
	})
}

func TestPoolSurvivesLossOfExtraSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0), 2)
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
		p := NewPool(first, 2)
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
		time.Sleep(poolRetry)
		poolFill(t, p, 1)
		poolStreams(t, p, 4, 1)
		echoAll(t, conns)
	})
}

// A stream asked for at the moment the extra session retires must not fail.
func TestPoolDialDuringRetirement(t *testing.T) {
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			srv := echoServer(1, Limits{})
			defer srv.Close()
			p := NewPool(connectAs(t, srv, "device", 0), 2)
			defer p.Close()
			poolFill(t, p, 1)
			poolFill(t, p, 1)[0].(*Stream).Abort()
			time.Sleep((poolQuietChecks + 1) * poolCheck)
			echoAll(t, poolFill(t, p, 1))
		})
	}
}

func TestPoolCloseLeavesNothingOnExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := echoServer(4, Limits{})
		defer srv.Close()
		p := NewPool(connectAs(t, srv, "device", 0), 3)
		poolFill(t, p, 9)
		p.Close()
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
