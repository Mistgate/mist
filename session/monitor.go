package session

import "time"

// One monitor per attached path. It owns speculative opens; run waits for
// it before transferring an unfinished preparation to the retry loop.
func (s *state) monitor(l *link, timeout time.Duration, stop <-chan struct{}) {
	step := timeout / 3
	c := l.client
	if c != nil {
		step = min(step, activeTick)
	}
	tick := time.NewTicker(step)
	defer tick.Stop()
	idle := false
	var candidate *opening
	var due <-chan time.Time
	var ready <-chan struct{}
	var network uint64
	var checked, suspect bool
	var timer *time.Timer
	schedule := func() {
		if c == nil || l.index == 0 || c.opts.FailbackDelay < 0 {
			return
		}
		s.mu.Lock()
		network = c.network
		failures := c.history[0].ConsecutiveFailures
		s.mu.Unlock()
		delay := c.opts.FailbackDelay
		if checked {
			delay = min(delay/2, 2*time.Second)
		} else if failures > 1 {
			delay *= 1 << min(failures-1, 3)
		}
		if timer == nil {
			timer = time.NewTimer(delay)
		} else {
			timer.Reset(delay)
		}
		due = timer.C
	}
	schedule()
	defer func() {
		candidate.discard()
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-stop:
			return
		case <-s.ctx.Done():
			l.Close()
			return
		case <-l.active:
			tick.Reset(step)
			idle = false
		case <-due:
			due = nil
			s.mu.Lock()
			live := s.link == l && !s.closing
			changed := network != c.network
			s.mu.Unlock()
			if !live || suspect || changed {
				checked = false
				schedule()
				continue
			}
			candidate = c.prepare(0, c.opts.OpenTimeout)
			ready = candidate.ready
		case <-ready:
			ready = nil
			f := candidate
			candidate = nil
			s.mu.Lock()
			live := s.link == l && !s.closing && c.network == network
			s.mu.Unlock()
			if !live || suspect {
				checked = false
			} else if terminalHandshake(f.err) {
				f.discard()
				s.stop(f.err)
				return
			} else if f.err != nil || f.conn == nil || f.ctx.Err() != nil {
				c.failed(0, 0)
				checked = false
			} else if !checked {
				// Require a second successful authenticated open after a stability gap.
				checked = true
			} else {
				// Keep B serving until A returns WELCOME. No concurrent session
				// handshake can run even if B disconnects while we wait. The wait
				// is bounded by the preparation timer (OpenTimeout); a lost WELCOME
				// is retried by reconnect, which the exit accepts for retryGrace.
				next, err := c.commit(f, l, true)
				if err == nil {
					l.successor = next
					return
				}
				if terminalHandshake(err) {
					f.discard()
					s.stop(err)
					return
				}
				c.failed(0, 0)
				checked = false
			}
			f.discard()
			schedule()
		case <-tick.C:
			s.mu.Lock()
			if s.link != l {
				s.mu.Unlock()
				l.Close()
				return
			}
			if idle != (len(s.streams) == 0) {
				idle = !idle
				if idle {
					tick.Reset(5 * time.Second)
				} else {
					tick.Reset(step)
				}
			}
			suspicious, cause := s.check(l, timeout)
			if cause != "" {
				l.cause, l.lostAt = cause, l.sent
				if cause == CauseBlocked {
					l.lostAt = l.queued
				}
				s.mu.Unlock()
				l.Close()
				return
			}
			if c == nil || s.closing || suspect == suspicious {
				s.mu.Unlock()
				continue
			}
			suspect = suspicious
			if suspect {
				c.metrics.Suspicions++
			} else {
				c.metrics.AvertedSwitches++
			}
			s.mu.Unlock()
			if suspect {
				if candidate != nil {
					candidate.discard()
					candidate, ready = nil, nil
				}
				checked = false
				if len(c.paths) > 1 {
					l.warm = c.prepare(c.order()[0], min(c.opts.OpenTimeout, c.opts.RetryBudget))
				}
			} else {
				l.warm.discard()
				l.warm = nil
				schedule()
			}
		}
	}
}
