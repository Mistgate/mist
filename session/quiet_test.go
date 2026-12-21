package session

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
)

func writeQuietProbe(t *testing.T, s *state) {
	t.Helper()
	r, live := s.next(s.link)
	if !live || r.Kind != frame.Ping || !s.beginProbe(s.link, r.Pos) {
		t.Fatal("wanted a written PING")
	}
}

func TestF3SingleTCPQuiet(t *testing.T) {
	const ms = time.Millisecond
	for _, test := range []struct {
		name                   string
		pause, stall, deadline time.Duration
	}{
		{"default", 0, 2500 * ms, 815 * ms},
		{"fast", 455 * ms, 2500 * ms, 455 * ms},
		{"long", 900 * ms, 2500 * ms, 900 * ms},
		{"bounded", 0, 600 * ms, 600 * ms},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, _ := flowFixture(t, true)
				l := s.link
				l.client = &Client{st: s, opts: Options{PauseTolerance: test.pause}}
				l.lastPayload = time.Now()
				l.progressAt(l.lastPayload)
				time.Sleep(60 * ms)
				s.check(l, test.stall)
				writeQuietProbe(t, s)
				time.Sleep(test.deadline / 2)
				if warm, cause := s.check(l, test.stall); !warm || cause != "" {
					t.Fatalf("want B preparation only, got %v %v", warm, cause)
				}
				writeQuietProbe(t, s)
				time.Sleep(test.deadline/2 - ms)
				if _, cause := s.check(l, test.stall); cause != "" {
					t.Fatalf("premature timeout: %v", cause)
				}
				time.Sleep(ms)
				if _, cause := s.check(l, test.stall); cause != CauseTimeout {
					t.Fatalf("no timeout on sustained silence: %v", cause)
				}
			})
		})
	}
}

func TestF3PauseDuringProbe(t *testing.T) {
	// No intervening DATA or ACK. The pause starts while the PING is
	// travelling to the peer or while its reply is travelling back.
	for _, offset := range []time.Duration{40 * time.Millisecond, 90 * time.Millisecond} {
		synctest.Test(t, func(t *testing.T) {
			s, _ := flowFixture(t, true)
			l := s.link
			l.client = &Client{st: s}
			l.lastPayload = time.Now()
			l.progressAt(l.lastPayload)
			time.Sleep(60 * time.Millisecond)
			s.check(l, 2500*time.Millisecond)
			writeQuietProbe(t, s)
			first := l.firstID
			time.Sleep(offset)
			// Keep the remaining propagation delay on both legs.
			reply := l.sent.Add(l.rtt + 700*time.Millisecond)
			for time.Until(reply) > activeTick {
				time.Sleep(activeTick)
				if _, cause := s.check(l, 2500*time.Millisecond); cause != "" {
					t.Fatalf("pause at %v caused %s after %v", offset, cause, time.Since(l.sent))
				}
				if !l.queued.IsZero() {
					writeQuietProbe(t, s)
				}
			}
			time.Sleep(time.Until(reply))
			l.acceptPong(first)
			if !l.sent.IsZero() || !l.second.IsZero() {
				t.Fatal("late first PONG did not cancel both probes")
			}
		})
	}
}

func TestF3LateProgressNeedsProof(t *testing.T) {
	const ms = time.Millisecond
	for _, recover := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s, st := flowFixture(t, true)
			l := s.link
			l.client = &Client{st: s}
			data := func(at uint64) {
				t.Helper()
				if err := s.apply(l, frame.Record{Kind: frame.Data, Epoch: 1, ID: st.id, Pos: at, Body: make([]byte, 4096)}); err != nil {
					t.Fatal(err)
				}
			}
			data(0)
			time.Sleep(50 * ms)
			s.check(l, 2500*ms)
			writeQuietProbe(t, s)
			time.Sleep(420 * ms)
			s.check(l, 2500*ms)
			writeQuietProbe(t, s)
			time.Sleep(320 * ms)
			data(4096)
			last, grace := l.progress, l.grace
			time.Sleep(80 * ms)
			data(4096)
			if l.progress != last || l.lastPayload != last || l.grace != grace {
				t.Fatal("replayed DATA extended the grace")
			}
			if warm, cause := s.check(l, 2500*ms); !warm || cause != "" {
				t.Fatal("expected to keep B warm while awaiting proof", cause)
			}
			if recover {
				l.acceptPong(l.firstID)
				if warm, cause := s.check(l, 2500*ms); warm || cause != "" || l.autoGuard || !l.sent.IsZero() {
					t.Fatal("late valid PONG did not avert handoff", cause)
				}
				return
			}
			// A broken uplink might still deliver arbitrarily many new bytes.
			for i := 2; i <= 5; i++ {
				time.Sleep(40 * ms)
				data(uint64(i) * 4096)
			}
			if _, cause := s.check(l, 2500*ms); cause != CauseTimeout {
				t.Fatal("one-way progress kept a broken path alive", cause)
			}
		})
	}
}

func TestF3ShortRTTProbeCadence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := flowFixture(t, true)
		l := s.link
		l.client = &Client{st: s}
		l.rtt = 10 * time.Millisecond
		time.Sleep(time.Millisecond)
		l.last = time.Now()
		l.lastPayload = l.last
		l.progressAt(l.last)
		time.Sleep(activeTick)
		s.check(l, 2500*time.Millisecond)
		writeQuietProbe(t, s)
		time.Sleep(l.rtt)
		if err := s.apply(l, frame.Record{Kind: frame.Pong, Epoch: 1, Pos: l.firstID}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(activeTick)
		s.check(l, 2500*time.Millisecond)
		if !l.queued.IsZero() {
			t.Fatal("idle path inherited accelerated probing without new progress")
		}
	})
}
