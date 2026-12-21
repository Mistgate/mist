package session

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
)

// Model a network change without depending on OS routing or timers. When the
// interface is down, both dials fail immediately. The service socket stays live.
func TestNetworkChangeRetainsStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		server := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		}})
		defer server.Close()
		var first net.Conn
		var route atomic.Bool
		var failed atomic.Int32
		path := func(name string) Path {
			return Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				if first != nil && (name == "A" || !route.Load()) {
					failed.Add(1)
					return nil, errNoRoute
				}
				a, b := net.Pipe()
				if first == nil {
					first = a
				}
				go server.Serve(ctx, "device", b)
				return a, nil
			}}
		}
		c, err := Connect(t.Context(), []Path{path("A"), path("B")})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		roundTrip(t, conn, []byte("before handoff"))
		start := time.Now()
		first.Close()
		time.AfterFunc(2*time.Second, func() { route.Store(true) })
		// Exceed one window so the caller blocks on backpressure while offline.
		roundTrip(t, conn, bytes.Repeat([]byte("handoff!"), Window/4))
		elapsed := time.Since(start)
		if st := c.Stats(); !st.Connected || st.Path != "B" || dials.Load() != 1 || failed.Load() <= 4 || elapsed < 2*time.Second || elapsed > 3*time.Second {
			t.Fatalf("elapsed=%v failed=%d dials=%d stats=%+v", elapsed, failed.Load(), dials.Load(), st)
		}
		t.Logf("outage=2s recovery=%v path=B origin dials=%d", elapsed, dials.Load())
	})
}

var errNoRoute = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}

func TestReconnectDeadlineAndCancellation(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var calls int
			p := Path{Name: "offline", Open: func(context.Context) (io.ReadWriteCloser, error) {
				calls++
				return nil, errNoRoute
			}}
			start := time.Now()
			client, err := Connect(t.Context(), []Path{p})
			if client != nil || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errNoRoute) {
				t.Fatalf("exhaustion lost the timeout or cause: %v", err)
			}
			// Even the shortest randomized waits must prevent a tight loop.
			if elapsed := time.Since(start); elapsed != 12*time.Second || calls < 3 || calls > 32 {
				t.Fatalf("elapsed=%v attempts=%d", elapsed, calls)
			}
		})
	})
	t.Run("cancel during backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			p := Path{Name: "offline", Open: func(context.Context) (io.ReadWriteCloser, error) {
				calls++
				return nil, errNoRoute
			}}
			start := time.Now()
			time.AfterFunc(10*time.Millisecond, cancel)
			_, err := Connect(ctx, []Path{p})
			if elapsed := time.Since(start); !errors.Is(err, context.Canceled) || elapsed != 10*time.Millisecond || calls != 1 {
				t.Fatalf("elapsed=%v attempts=%d err=%v", elapsed, calls, err)
			}
		})
	})
	t.Run("stalled open", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			p := Path{Name: "stalled", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				calls++
				<-ctx.Done()
				return nil, ctx.Err()
			}}
			start := time.Now()
			opts := Options{OpenTimeout: time.Second, RetryBudget: 1500 * time.Millisecond}
			_, err := ConnectWith(t.Context(), []Path{p}, opts)
			if elapsed := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || elapsed != opts.RetryBudget || calls != 2 {
				t.Fatalf("elapsed=%v attempts=%d err=%v", elapsed, calls, err)
			}
		})
	})
}

// A bad certificate does not become a permanent ban. While B is transiently
// offline, try it again without probing rejected A on every pass. After a
// successful attachment, A must be usable on the next change of network.
func TestPathRejectionScope(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Dial: dial})
		defer srv.Close()
		ok := testPath(srv, "owner")
		var countA, countB atomic.Int32
		var liveB io.ReadWriteCloser
		a := Path{Name: "A", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if countA.Add(1) == 1 {
				return nil, ErrPathRejected
			}
			return ok.Open(ctx)
		}}
		b := Path{Name: "B", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if countB.Add(1) < 4 {
				return nil, errNoRoute
			}
			c, err := ok.Open(ctx)
			liveB = c
			return c, err
		}}
		c, err := Connect(t.Context(), []Path{a, b})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if st := c.Stats(); st.Path != "B" || !st.Connected || countA.Load() != 1 || countB.Load() != 4 {
			t.Fatalf("initial connection: %+v A=%d B=%d", st, countA.Load(), countB.Load())
		}
		liveB.Close()
		synctest.Wait()
		if st := c.Stats(); st.Path != "A" || !st.Connected || countA.Load() != 2 {
			t.Fatalf("next recovery: %+v attempts on A=%d", st, countA.Load())
		}
	})
}

func TestNoFallbackAfterSessionReject(t *testing.T) {
	for _, code := range []uint64{frame.Refused, frame.Capacity, frame.Expired, frame.Canceled, frame.OriginLost, frame.Protocol} {
		var attempts atomic.Int32
		p := Path{Open: func(context.Context) (io.ReadWriteCloser, error) {
			if attempts.Add(1) != 1 {
				return nil, ErrRefused
			}
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				if request, err := frame.Read(b); err == nil {
					frame.Write(b, frame.Record{Kind: frame.Reject, Epoch: request.Epoch, Pos: code})
				}
			}()
			return a, nil
		}}
		c, err := Connect(t.Context(), []Path{p, p})
		if c != nil || !errors.Is(err, reason(code)) || attempts.Load() != 1 {
			t.Fatalf("REJECT %d: attempts=%d err=%v", code, attempts.Load(), err)
		}
	}
}

func TestOutagePastBudgetEndsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Dial: dial})
		defer srv.Close()
		var path io.ReadWriteCloser
		var attempts atomic.Int32
		p := Path{Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			if attempts.Add(1) > 1 {
				return nil, errNoRoute
			}
			c, err := testPath(srv, "owner").Open(ctx)
			path = c
			return c, err
		}}
		c, err := Connect(t.Context(), []Path{p})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		start := time.Now()
		path.Close()
		<-c.Done()
		if elapsed := time.Since(start); elapsed != 12*time.Second || c.Stats().Connected {
			t.Fatalf("elapsed=%v attempts=%d stats=%+v", elapsed, attempts.Load(), c.Stats())
		}
		_, err = c.DialContext(t.Context(), "tcp", "echo.test:443")
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errNoRoute) {
			t.Fatalf("cause=%v", err)
		}
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if len(srv.Counts()) != 0 {
			t.Fatal("expired session retained after TTL")
		}
	})
}
