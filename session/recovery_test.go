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

func TestF3FailbackHonorsDenial(t *testing.T) {
	for _, reject := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			srv := NewServer(ServerConfig{Dial: dial})
			defer srv.Close()
			p := testPath(srv, "device")
			var tries atomic.Int32
			a := Path{Name: "A", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				if tries.Add(1) == 1 {
					return nil, ErrPathRejected
				}
				if !reject {
					return nil, ErrRefused
				}
				if tries.Load() == 2 {
					return p.Open(ctx)
				}
				front, back := net.Pipe()
				go func() {
					defer back.Close()
					if req, err := frame.Read(back); err == nil {
						frame.Write(back, frame.Record{Kind: frame.Reject, Epoch: req.Epoch, Pos: frame.Refused})
					}
				}()
				return front, nil
			}}
			cl, err := ConnectWith(t.Context(), []Path{a, p}, Options{FailbackDelay: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			select {
			case <-cl.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("denial ignored")
			}
			if _, err := cl.DialContext(t.Context(), "tcp", "echo.test:443"); !errors.Is(err, ErrRefused) || cl.Stats().Resumes != 0 {
				t.Fatalf("refusal err=%v stats=%+v", err, cl.Stats())
			}
		})
	}
}

func TestF3ProofTracksWrittenBytes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, st := flowFixture(t, true)
		l := s.link
		l.client = &Client{st: s}
		st.send.Write([]byte("abcd"))
		st.cursor, st.sentHigh = 1, 3 // replay still behind a previous epoch's high-water mark
		l.queueProbe()
		time.Sleep(800 * time.Millisecond)
		if !l.sent.IsZero() {
			t.Fatal("queued PING already timed")
		}
		if suspect, cause := s.check(l, 2500*time.Millisecond); suspect || cause != "" {
			t.Fatal("queued probe treated as lost", cause)
		}
		writePing := func() {
			t.Helper()
			r, ok := s.next(l)
			if !ok || r.Kind != frame.Ping || !s.beginProbe(l, r.Pos) {
				t.Fatal("expected PING")
			}
		}
		writePing()
		first := l.probe
		if time.Since(l.sent) != 0 {
			t.Fatal("included queue delay")
		}
		ack := func(pos uint64) {
			t.Helper()
			if err := s.apply(l, frame.Record{Kind: frame.Ack, ID: st.id, Pos: pos, Epoch: 1}); err != nil {
				t.Fatal(err)
			}
		}
		ack(3)
		if l.sent.IsZero() {
			t.Fatal("old data ACK counted as proof")
		}
		time.Sleep(475 * time.Millisecond)
		if suspect, cause := s.check(l, time.Second); !suspect || cause != "" {
			t.Fatalf("expected suspicion only, got %t %s", suspect, cause)
		}
		writePing()
		if _, cause := s.check(l, time.Second); cause != "" {
			t.Fatal("second probe had no time to return")
		}
		st.sentHigh, st.cursor = 4, 4
		ack(4)
		if !l.sent.IsZero() || l.ping != 0 {
			t.Fatal("fresh ACK ignored")
		}
		l.queueProbe()
		writePing()
		l.acceptPong(first)
		if l.sent.IsZero() {
			t.Fatal("stale PONG accepted")
		}
		first = l.probe
		time.Sleep(455 * time.Millisecond)
		s.check(l, time.Second)
		writePing()
		l.acceptPong(first)
		if !l.sent.IsZero() {
			t.Fatal("late first PONG ignored")
		}
	})
}

func TestF3StaggeredWinnerOwnsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := NewServer(ServerConfig{Dial: dial})
		defer server.Close()
		start := time.Now()
		var canceled atomic.Bool
		slow := Path{Name: "slow", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			<-ctx.Done()
			canceled.Store(true)
			return nil, ctx.Err()
		}}
		b := testPath(server, "device")
		b.Name = "B"
		cl, err := Connect(t.Context(), []Path{slow, b})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		synctest.Wait()
		if stats := cl.Stats(); stats.Path != "B" || stats.Epoch != 1 || !canceled.Load() || time.Since(start) != 250*time.Millisecond {
			t.Fatalf("elapsed=%v canceled=%v stats=%+v", time.Since(start), canceled.Load(), stats)
		}
		if server.Counts()["device"] != 1 {
			t.Fatal("duplicate session")
		}
	})
}

// An authenticated but stalled primary cannot prevent preparation of a
// backup. The backup must not spend any epoch while the primary can win.
func TestF3DelayedWelcome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var prepared, disposed, wrote atomic.Bool
		a := Path{Name: "A", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			front, back := net.Pipe()
			go func() {
				defer back.Close()
				first, err := frame.Read(back)
				if err != nil {
					return
				}
				time.Sleep(400 * time.Millisecond)
				frame.Write(back, frame.Record{Kind: frame.Welcome, Epoch: first.Epoch})
				frame.Read(back)
			}()
			return front, nil
		}}
		b := Path{Name: "B", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			prepared.Store(time.Since(start) == 250*time.Millisecond)
			front, back := net.Pipe()
			go func() {
				defer back.Close()
				if _, err := frame.Read(back); err == nil {
					wrote.Store(true)
				}
				disposed.Store(true)
			}()
			return front, nil
		}}
		cl, err := Connect(t.Context(), []Path{a, b})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		synctest.Wait()
		if stats := cl.Stats(); !prepared.Load() || !disposed.Load() || wrote.Load() || stats.Path != "A" || stats.Epoch != 1 {
			t.Fatalf("prepared=%v disposed=%v wrote=%v stats=%+v", prepared.Load(), disposed.Load(), wrote.Load(), stats)
		}
	})
}

func TestF3HealthyBackupSurvivesFlappingPrimary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dials, tries atomic.Int32
		srv := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		}})
		defer srv.Close()
		var active atomic.Pointer[net.Conn]
		path := func(name string) Path {
			return Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				if name == "A" && tries.Add(1) == 3 {
					return nil, ErrPathRejected
				}
				a, b := net.Pipe()
				if name == "A" {
					active.Store(&a)
				}
				go srv.Serve(ctx, "device", b)
				return a, nil
			}}
		}
		events := make(chan PathSwitch, 4)
		cl, err := ConnectWith(t.Context(), []Path{path("A"), path("B")}, Options{
			FailbackDelay: time.Second, OnEvent: func(e PathSwitch) { events <- e },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		conn, err := cl.DialContext(t.Context(), "tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		roundTrip(t, conn, []byte("before"))
		(*active.Load()).Close()
		synctest.Wait()
		if e := <-events; e.Cause != CauseTransport || e.From != "A" || e.To != "B" || e.Epoch != 2 {
			t.Fatalf("switch %+v", e)
		}
		time.Sleep(1600 * time.Millisecond) // successful probe, then an invalid certificate
		synctest.Wait()
		if st := cl.Stats(); tries.Load() != 3 || st.Path != "B" || st.Epoch != 2 || len(events) != 0 {
			t.Fatalf("premature return: %+v", st)
		}
		roundTrip(t, conn, []byte("during"))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if st := cl.Stats(); st.Path != "B" || st.Epoch != 2 || tries.Load() != 4 {
			t.Fatalf("missing hysteresis: %+v", st)
		}
		time.Sleep(500 * time.Millisecond)
		synctest.Wait()
		if st := cl.Stats(); st.Path != "A" || st.Epoch != 3 || st.Switches != 2 || st.Failbacks != 1 || st.Resumes != 2 {
			t.Fatalf("no automatic return: %+v", st)
		}
		if e := <-events; e.Cause != CauseFailback || e.From != "B" || e.To != "A" || e.Epoch != 3 {
			t.Fatalf("failback %+v", e)
		}
		roundTrip(t, conn, []byte("after"))
		if dials.Load() != 1 || srv.ResumeReuses() != 0 {
			t.Fatal("origin or token reused incorrectly")
		}
		if h := cl.PathHistory(); h[0].Failures != 2 || h[0].Attachments != 2 || h[1].Attachments != 1 {
			t.Fatalf("history %+v", h)
		}
		cl.NetworkChanged()
		if h := cl.PathHistory(); h[0].Name != "A" || h[0].Failures != 0 || h[0].Attachments != 0 || cl.Stats().Epoch != 3 {
			t.Fatalf("did not reset history: %+v", h)
		}
	})
}
