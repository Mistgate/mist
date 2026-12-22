package session

import (
	"bytes"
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

// Stall the policy twice after claiming ownership, first during failback
// and then on its retry. Two full opening timeouts exceed the old 5s
// lost-WELCOME window, but are still within the default retry budget.
func TestPolicyOutageDuringFailback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var opens, checks, dials atomic.Int32
		s := NewServer(ServerConfig{
			Dial: func(context.Context, string, string, string) (net.Conn, error) {
				dials.Add(1)
				a, b := net.Pipe()
				go func() { defer b.Close(); io.Copy(b, b) }()
				return a, nil
			},
			CheckAccess: func(ctx context.Context, _ string) error {
				switch checks.Add(1) {
				case 6, 8: // START on A and the first RESUME on B have succeeded.
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			},
		})
		defer s.Close()
		var first net.Conn
		path := func(name string) Path {
			return Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				a, b := net.Pipe()
				n := byte(opens.Add(1))
				if n == 1 {
					first = a
				}
				go s.Serve(ctx, "owner", proofConn{settingsConn{b}, n, true})
				return proofConn{settingsConn{a}, n, true}, nil
			}}
		}
		c, err := ConnectWith(t.Context(), []Path{path("A"), path("B")}, Options{FailbackDelay: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		roundTrip(t, conn, []byte("before"))
		first.Close()
		synctest.Wait()
		if c.Stats().Path != "B" {
			t.Fatal("expected B before the delayed return to A")
		}
		roundTrip(t, conn, []byte("backup"))
		time.Sleep(8 * time.Second)
		synctest.Wait()
		if st := c.Stats(); !st.Connected || st.Epoch != 5 || !st.ProtectedResume || dials.Load() != 1 || s.ResumeReuses() != 0 {
			t.Fatalf("checks=%d dials=%d reuses=%d stats=%+v", checks.Load(), dials.Load(), s.ResumeReuses(), st)
		}
		roundTrip(t, conn, []byte("recovered"))
	})
}

// A prolonged outage after claim must neither serve data without policy
// approval nor keep an abandoned origin alive past the normal resume TTL.
func TestPolicyOutageBudgetAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts, checks, origins atomic.Int32
		var cut io.ReadWriteCloser
		s := NewServer(ServerConfig{ResumeTTL: 3 * time.Second,
			Dial: func(context.Context, string, string, string) (net.Conn, error) {
				origins.Add(1)
				a, b := net.Pipe()
				go func() { defer origins.Add(-1); defer b.Close(); io.Copy(b, b) }()
				return a, nil
			},
			CheckAccess: func(ctx context.Context, id string) error {
				n := checks.Add(1)
				if n > 2 && n%2 == 0 {
					return errors.New("policy store down")
				}
				return nil
			},
		})
		defer s.Close()
		p := Path{Name: "path", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			a, b := net.Pipe()
			n := byte(attempts.Add(1))
			if n == 1 {
				cut = a
			}
			go s.Serve(ctx, "owner", proofConn{settingsConn{b}, n, true})
			return proofConn{settingsConn{a}, n, true}, nil
		}}
		c, err := ConnectWith(t.Context(), []Path{p}, Options{RetryBudget: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		roundTrip(t, conn, []byte("ready"))
		synctest.Wait()
		start := time.Now()
		cut.Close()
		<-c.Done()
		synctest.Wait()
		_, err = conn.Read(make([]byte, 1))
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second || attempts.Load() < 3 || c.Stats().Resumes != 0 || s.ResumeReuses() != 0 {
			t.Fatalf("unexpected result: err=%v elapsed=%s attempts=%d stats=%+v", err, time.Since(start), attempts.Load(), c.Stats())
		}
		if s.Counts()["owner"] != 1 || origins.Load() != 1 {
			t.Fatal("temporary error retired the origin")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if len(s.Counts()) != 0 || origins.Load() != 0 {
			t.Fatal("detached state outlived TTL")
		}
	})
}

func TestPolicyCancellationAfterClaim(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const ttl = 3 * time.Second
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		checks := 0
		s := NewServer(ServerConfig{Dial: dial, ResumeTTL: ttl,
			CheckAccess: func(check context.Context, id string) error {
				checks++
				if checks == 2 {
					cancel()
					<-check.Done()
				}
				return nil // the second approval arrives after cancellation
			},
		})
		defer s.Close()
		var request, reply bytes.Buffer
		if err := frame.Write(&request, frame.Record{Kind: frame.Start, Epoch: 1, Body: make([]byte, 32)}); err != nil {
			t.Fatal(err)
		}
		// Record attempted writes even after cancellation closes the path.
		path := struct {
			io.ReadCloser
			io.Writer
		}{io.NopCloser(&request), &reply}
		s.Serve(ctx, "owner", path)
		if checks != 2 || reply.Len() != 0 {
			t.Fatalf("checks=%d reply bytes=%d", checks, reply.Len())
		}
		time.Sleep(ttl - time.Nanosecond)
		synctest.Wait()
		if s.Counts()["owner"] != 1 {
			t.Fatal("canceled claim was not retained until TTL")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if len(s.Counts()) != 0 {
			t.Fatal("canceled claim outlived TTL")
		}
	})
}

func TestPolicyDeadlineAndLegacyVeto(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		s := NewServer(ServerConfig{Dial: dial,
			Allow: func(id string) bool { return id == "owner" },
			CheckAccess: func(ctx context.Context, id string) error {
				calls.Add(1)
				<-ctx.Done()
				return nil // an approval arriving after the handshake expired
			},
		})
		defer s.Close()
		if _, err := Connect(t.Context(), []Path{testPath(s, "revoked")}); !errors.Is(err, ErrRefused) || calls.Load() != 0 {
			t.Fatalf("legacy denial overridden: %v, calls=%d", err, calls.Load())
		}
		started := time.Now()
		c, err := ConnectWith(t.Context(), []Path{testPath(s, "owner")}, Options{OpenTimeout: 8 * time.Second, RetryBudget: 6 * time.Second})
		synctest.Wait()
		if c != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != 6*time.Second || calls.Load() < 2 || len(s.Counts()) != 0 {
			t.Fatalf("late approval: err=%v elapsed=%s checks=%d entries=%d", err, time.Since(started), calls.Load(), len(s.Counts()))
		}
	})
}
