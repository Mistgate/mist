package session

import "time"

const (
	activeTick     = 15 * time.Millisecond
	fastProbeWait  = 455 * time.Millisecond
	singleTCPPause = 700 * time.Millisecond
)

type probing struct {
	progress                               time.Time // last new TCP byte received or cumulative ACK advance
	autoGuard                              bool
	warmedWhileQueued                      bool
	lastSend                               time.Time
	queued, second, lastProbe, lastPayload time.Time
	firstID                                uint64
	floor                                  map[uint32]uint64
	grace                                  time.Duration
}

func (l *link) queueProbe() {
	l.queued = time.Now()
	l.probe++
	l.ping = l.probe
}

// Timestamp when the writer reaches the record, never while it waits behind
// data. The same writer sends subsequent DATA. Capture the all-epoch high
// water mark, including bytes about to be replayed after a RESUME.
func (s *state) beginProbe(l *link, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != l || l.queued.IsZero() || id != l.probe {
		return false
	}
	now := time.Now()
	l.queued = time.Time{}
	l.lastProbe = now
	if !l.sent.IsZero() {
		l.second = now
		return true
	}
	l.sent = now
	l.firstID = id
	if l.floor == nil {
		l.floor = make(map[uint32]uint64)
	}
	clear(l.floor)
	inbound := now.Sub(l.lastPayload) < time.Second
	outbound := now.Sub(l.lastSend) < time.Second
	singleTCP := false
	for id, st := range s.streams {
		singleTCP = len(s.streams) == 1 && st.target.network == "tcp"
		l.floor[id] = st.sentHigh
		if st.send.Len() >= 16<<10 {
			outbound = true
		}
	}
	l.grace = 0
	// With no bulk traffic an idle radio may still be waking up. With
	// simultaneous bulk traffic in both directions a probe can queue twice.
	if l.client != nil {
		if len(s.streams) > 1 || inbound == outbound {
			l.grace = 900 * time.Millisecond
		} else if singleTCP && l.client.opts.PauseTolerance == 0 {
			// A radio pause can start while either leg of this PING is
			// in flight. Silence before the write cannot pay for that RTT.
			l.autoGuard = true
			l.grace = singleTCPPause + l.probeReturnTime()
		}
		l.grace = max(l.grace, l.client.opts.PauseTolerance)
	}
	return true
}

func (l *link) probeReturnTime() time.Duration {
	return l.rtt + 2*l.jitter + activeTick
}

// Progress is not proof of two-way reachability. If bytes already in flight
// arrive just before the deadline, allow one bounded round trip for a PONG.
// A stream continuously sending in only one direction cannot renew this cap.
func (l *link) progressAt(now time.Time) {
	l.progress = now
	if !l.autoGuard {
		return
	}
	returnWait := l.probeReturnTime()
	age := now.Sub(l.sent)
	l.grace = max(l.grace, min(age, singleTCPPause+returnWait)+returnWait)
}

func (l *link) proved() {
	l.warmedWhileQueued = false
	l.autoGuard = false
	l.queued = time.Time{}
	l.ping = 0
	l.sent = time.Time{}
	l.second = time.Time{}
	l.grace = 0
}

func (l *link) acceptPong(id uint64) {
	if l.sent.IsZero() {
		return
	}
	at := l.sent
	if id != l.firstID {
		if id != l.probe || l.second.IsZero() {
			return
		}
		at = l.second
	}
	sample := max(time.Since(at), time.Nanosecond)
	delta := sample - l.rtt
	l.jitter += (delta.Abs() - l.jitter) / 4
	if l.rtt == 0 {
		l.rtt = sample
	} else {
		l.rtt += delta / 8
	}
	l.proved()
}

// Bound both a locally blocked writer and a peer missing repeated probes.
// Caller holds the session lock.
func (s *state) check(l *link, timeout time.Duration) (suspect bool, dead SwitchCause) {
	now := time.Now()
	idle := now.Sub(l.last)
	limit, period := timeout, timeout
	active := l.client != nil && len(s.streams) > 0
	gap := timeout / 3
	if len(s.streams) == 0 {
		period = max(timeout, 45*time.Second)
		if s.exit != nil {
			period = max(period, 90*time.Second)
		}
		limit, gap = period, period/3
	} else if active {
		// The opposite leg may have started carrying payload after the
		// first probe left. Never shorten an outstanding probe's grace.
		if !l.sent.IsZero() && (len(s.streams) > 1 ||
			now.Sub(l.lastPayload) < time.Second && now.Sub(l.lastSend) < time.Second) {
			l.grace = max(l.grace, 900*time.Millisecond)
		}
		limit = min(timeout, max(fastProbeWait, 3*l.rtt+4*l.jitter, l.grace))
		gap = min(timeout/3, max(40*time.Millisecond, l.rtt/3))
		// On short paths start probing earlier after a TCP transfer stalls.
		// Require new progress since the last probe so idle links do not
		// inherit the faster cadence. The proof wait still starts on write.
		if len(s.streams) == 1 && l.client.opts.PauseTolerance == 0 && l.progress.After(l.lastProbe) && l.rtt > 0 {
			gap = min(gap, max(activeTick, l.rtt/4))
		}
	}
	// A queued PING is not a failed probe. A full HTTP/2 window can hold
	// the writer throughout a radio pause. Bound that state independently.
	if !l.queued.IsZero() {
		queued := now.Sub(l.queued)
		writeLimit := limit
		if active {
			writeLimit = timeout
			// A stalled HTTP/2 writer cannot even issue a probe. While the
			// peer still sends records, honor the full write deadline. Only
			// accelerate when both directions are quiet after TCP progress.
			// Keep room for a radio pause and multiple RTTs of backlog.
			if !l.progress.IsZero() {
				bound := max(1200*time.Millisecond, max(limit, 900*time.Millisecond, l.client.opts.PauseTolerance)+2*l.rtt+4*l.jitter)
				if idle >= bound {
					writeLimit = min(timeout, bound)
				}
				if queued < writeLimit && (l.warmedWhileQueued || queued >= bound/2 && idle >= bound/2) {
					l.warmedWhileQueued = true
					return true, ""
				}
			}
		}
		if queued >= writeLimit {
			return false, CauseBlocked
		}
	}
	if l.sent.IsZero() {
		if l.queued.IsZero() && (idle >= gap || now.Sub(l.lastProbe) >= period) {
			l.queueProbe()
			s.signal()
		}
		return false, ""
	}
	age := now.Sub(l.sent)
	if !active {
		if age >= limit {
			return false, CauseTimeout
		}
		return false, ""
	}
	// Overlap a cold TLS/HTTP path with the remainder of the proof wait.
	// For traffic that needs a longer grace period avoid early TLS churn.
	soft := limit / 2
	if l.grace <= fastProbeWait {
		soft = min(soft, max(140*time.Millisecond, l.rtt+l.rtt/2+2*l.jitter))
	}
	if age >= soft || !l.second.IsZero() || !l.queued.IsZero() {
		if l.second.IsZero() && l.queued.IsZero() {
			l.queueProbe()
			s.signal()
		}
		if !l.second.IsZero() && age >= limit && now.Sub(l.second) >= min(limit/2, max(l.rtt, 25*time.Millisecond)) {
			return true, CauseTimeout
		}
		return true, ""
	}
	// Releasing the writer alone is not proof from the peer. Keep the
	// existing prepared path until a reply instead of opening B twice.
	return l.warmedWhileQueued, ""
}
