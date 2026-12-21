package session

import (
	"net"
	"os"
	"time"

	"github.com/mistgate/mist/frame"
)

const closeWait = 5 * time.Second

// Protected by state.mu. Each exit stream has at most one cleanup timer.
// A FIN is only considered written on the path that actually wrote it.
type streamClose struct {
	finEpoch                                uint64
	closing, cleanEOF, failedTail, retiring bool
	cleanupTimer                            *time.Timer
	expires                                 time.Time
}

// Close stops reads and writes. For TCP it orders FIN after accepted writes
// and waits up to five seconds (or an earlier write deadline) for their ACK
// and a completed FIN write. This is not an acknowledgement of FIN or proof
// of processing by the origin application. Use CloseWrite to read a reply.
// On timeout it discards outstanding data and returns os.ErrDeadlineExceeded.
// UDP has no acknowledgement or half-close and is canceled immediately.
func (st *Stream) Close() error {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.closing {
		return nil
	}
	st.closing = true
	if st.err != nil {
		if st.failedTail {
			return st.err
		}
		return nil
	}
	if st.target.network == "udp" {
		st.abort(frame.Canceled)
		return nil
	}
	st.localFin = true
	st.notify()
	s.signal()
	end := time.Now().Add(closeWait)
	for st.err == nil {
		if st.delivered() {
			st.abort(frame.Canceled)
			return nil
		}
		deadline := end
		if !st.writeBy.IsZero() && st.writeBy.Before(deadline) {
			deadline = st.writeBy
		}
		if !time.Now().Before(deadline) {
			st.abort(frame.Canceled)
			return os.ErrDeadlineExceeded
		}
		st.wait(deadline)
	}
	return st.err
}

// Abort cancels both directions immediately, including a concurrent Close.
// Unacknowledged TCP bytes can be lost.
func (st *Stream) Abort() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	st.closing = true
	st.abort(frame.Canceled)
	return nil
}

func (st *Stream) delivered() bool {
	l := st.s.link
	return st.send.Len() == 0 && st.finSent && l != nil && st.finEpoch == l.epoch
}

func (s *state) finWritten(l *link, id uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.streams[id]
	if s.link != l || st == nil || st.err != nil || !st.finSent {
		return
	}
	st.finEpoch = l.epoch
	st.notify()
	st.finishIfDrained()
}

// Advance the cumulative ACK only after handing bytes to the application or
// origin socket. The upload pump alone owns any uncommitted read across RESUME.
func (st *Stream) consume(n int) {
	st.consumed += uint64(n)
	st.consumedBytes(n)
	st.wantAck = true
	st.s.signal()
	st.touch()
	st.finishIfDrained()
}

func (st *Stream) finishIfDrained() {
	if !st.remoteFin || !st.localFin || st.closing || st.err != nil ||
		st.received != st.consumed || !st.delivered() {
		return
	}
	if st.s.exit != nil {
		// A legacy peer might keep its handle after consuming the response.
		// Leave time for FIN delivery and a path change before reclaiming it.
		if !st.retiring {
			// A replayed FIN after RESUME must not restart this interval.
			st.retiring = true
			st.armCleanup(st.releaseWait())
		}
		return
	}
	// next() emits any final ACK before RESET. Keep EOF observable even
	// after CLOSED releases the slot, until the application calls Close.
	st.cleanEOF = true
	st.abort(frame.Canceled)
}

// Only real progress refreshes the exit's idle limit. Duplicate ACKs, PING,
// WINDOW and OPEN replays do not. Avoid resetting a timer on every DATA.
func (st *Stream) touch() {
	if srv := st.s.exit; srv != nil && srv.cfg.StreamIdleTimeout > 0 {
		st.expires = time.Now().Add(srv.cfg.StreamIdleTimeout)
	}
}

func (st *Stream) releaseWait() time.Duration {
	cfg := &st.s.exit.cfg
	return max(time.Second, cfg.ResumeTTL, cfg.Stall)
}

func (st *Stream) boundReset() {
	if st.s.exit != nil {
		// A peer that withholds CLOSED must not pin an exit slot forever.
		// The high stream ID prevents reopening a retired socket.
		st.armCleanup(st.releaseWait())
	}
}

func (st *Stream) armCleanup(d time.Duration) {
	st.expires = time.Now().Add(d)
	if st.cleanupTimer == nil {
		st.cleanupTimer = time.AfterFunc(d, st.cleanup)
	} else {
		st.cleanupTimer.Reset(d)
	}
}

func (st *Stream) stopCleanup() {
	if st.cleanupTimer != nil {
		st.cleanupTimer.Stop()
		st.cleanupTimer = nil
	}
}

func (st *Stream) cleanup() {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.cleanupTimer == nil || s.streams[st.id] != st {
		return
	}
	if d := time.Until(st.expires); d > 0 {
		st.cleanupTimer.Reset(d)
		return
	}
	if st.err != nil {
		s.remove(st, net.ErrClosed)
		return
	}
	if st.remoteFin && st.localFin && st.consumed == st.received && st.send.Len() == 0 {
		st.abort(frame.Canceled)
	} else {
		st.abort(frame.Expired)
	}
}
