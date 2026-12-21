package session

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestF5WriterStall(t *testing.T) {
	const ms = time.Millisecond
	for _, tc := range []struct {
		name              string
		pause             time.Duration
		progress, recover bool
	}{
		{name: "both silent"},
		{name: "live reader", progress: true},
		{name: "explicit wait", pause: 1700 * ms},
		{name: "radio pause", recover: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, _ := flowFixture(t, true)
				l := s.link
				l.client = &Client{st: s, opts: Options{PauseTolerance: tc.pause}}
				l.lastPayload = time.Now()
				l.progressAt(l.lastPayload)
				l.queueProbe()
				check := func(warm bool, want SwitchCause) {
					t.Helper()
					got, why := s.check(l, 2500*ms)
					if warm != got || why != want {
						t.Fatalf("warm=%v cause=%q, want %v %q", got, why, warm, want)
					}
				}
				time.Sleep(700 * ms)
				check(tc.pause == 0, "")
				if tc.recover {
					writeQuietProbe(t, s)
					check(true, "")
					time.Sleep(100 * ms)
					l.acceptPong(l.firstID)
					l.last = time.Now()
					check(false, "")
					return
				}
				time.Sleep(500 * ms)
				switch {
				case tc.progress:
					l.last = time.Now()
					l.progressAt(l.last)
					check(true, "")
					time.Sleep(1300 * ms)
				case tc.pause != 0:
					check(true, "")
					time.Sleep(700 * ms)
				}
				check(false, CauseBlocked)
			})
		})
	}
}
