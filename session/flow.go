package session

import (
	"math"
	"time"

	"github.com/mistgate/mist/frame"
)

// Each direction has 32 KiB of guaranteed window per allowed stream (2 MiB at
// the default limit, 8 MiB at MaxStreamLimit) plus a shared growth budget.
// These are limits on logical bytes, not allocations made at stream open.
const (
	MaxWindow          = 2 << 20
	WindowGrowthBudget = 2 << 20

	// Fit a full record plus the nine-byte HTTP/2 DATA header into one
	// 16 KiB TLS plaintext record. MaxData remains the v1 decode limit.
	pathPayload = frame.MaxData - frame.Header - 9
)

type flowControl struct {
	rxSize, txSize   int    // reserved high-water marks for the life of the stream
	rxLimit, txLimit uint64 // absolute credit on the current path
	grant            uint64 // follows the ACK that established its base
	started          time.Time
	read             int
}

func (f *flowControl) resetPath() {
	// A replacement path can be v1. Retain the bytes and reservations, but
	// replay only within the base credit until new WINDOWs have been exchanged.
	f.txLimit, f.rxLimit, f.grant = 0, 0, 0
	f.started, f.read = time.Time{}, 0
}

// Growth is rare. Scan the bounded stream table only on a proposed increase,
// so that removing a stream automatically returns its reservation.
func (s *state) room(rx bool) int {
	left := WindowGrowthBudget
	for _, st := range s.streams {
		// A locally closed stream has already discarded its send buffer.
		// Its CLOSED may be lost even after the peer reallocates the credit.
		if !rx && st.err != nil {
			continue
		}
		size := st.flow.txSize
		if rx {
			size = st.flow.rxSize
		}
		left -= size - s.params.base()
	}
	return left
}

func (st *Stream) beginSample() {
	l := st.s.link
	f := &st.flow
	if l == nil || !l.window || f.rxSize >= st.s.params.ceiling() || !f.started.IsZero() {
		return
	}
	f.started = time.Now()
}

func (s *state) measureRTT(l *link) {
	// The client times WELCOME. Measure the reverse RTT on the first
	// TCP OPEN so the first upload burst has a sample too.
	if l.window && l.rtt == 0 && l.sent.IsZero() && l.queued.IsZero() {
		l.queueProbe()
		s.signal()
	}
}

// Grow only for sustained demand. Count bytes actually read within an RTT,
// not the amount a peer has queued or replayed. A slow reader retains its current credit.
func (st *Stream) consumedBytes(n int) {
	l := st.s.link
	f := &st.flow
	if l == nil || !l.window || f.started.IsZero() {
		return
	}
	f.read += n
	if l.rtt > 0 && time.Since(f.started) > max(l.rtt+l.rtt/8, 10*time.Millisecond) {
		f.started, f.read = time.Time{}, 0
		return
	}
	if f.read >= f.rxSize*2/3 {
		if l.rtt > 0 {
			// Grow only on demand. A smaller startup window sent fewer
			// bytes in the first RTT. Catch up to the cumulative v1
			// allowance (Window + 2*Window) on the first growth step.
			target := 2 * f.rxSize
			if f.rxSize < Window {
				target = 3*Window - f.rxSize
			}
			f.rxSize += min(target-f.rxSize, st.s.params.ceiling()-f.rxSize, st.s.room(true))
		}
		f.started, f.read = time.Time{}, 0
	}
}

// ACK always frees replay data and carries the implicit base credit. Larger
// grants are cumulative, with at most one update per quarter window.
func (st *Stream) queueGrant() {
	f := &st.flow
	if f.rxSize <= st.s.params.base() || st.s.link == nil || !st.s.link.window {
		return
	}
	limit := st.consumed + min(uint64(f.rxSize), math.MaxUint64-st.consumed)
	if f.rxLimit == 0 || limit-f.rxLimit >= uint64(f.rxSize/4) {
		f.grant = limit
	}
}

func (st *Stream) acceptGrant(pos uint64) error {
	f := &st.flow
	if pos == 0 || pos < f.txLimit || pos < st.base || pos-st.base > uint64(st.s.params.ceiling()) {
		return frame.ErrFrame
	}
	if size := int(pos - st.base); size > f.txSize {
		if size-f.txSize > st.s.room(false) {
			return frame.ErrFrame
		}
		f.txSize = size
	}
	if pos > f.txLimit {
		f.txLimit = pos
		st.notify()
		st.s.signal()
	}
	return nil
}

func (st *Stream) sendAllowance() int {
	if st.flow.txLimit > st.base {
		return max(st.s.params.base(), int(st.flow.txLimit-st.base))
	}
	return st.s.params.base()
}
