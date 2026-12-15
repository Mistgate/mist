package session

import (
	"bytes"
	"context"
	"git.mistgate.app/mistgate/mist/frame"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

type link struct {
	io.ReadWriteCloser
	epoch        uint64
	wake, active chan struct{}
	last         time.Time
	ping         uint64
	rtt, jitter  time.Duration
	probe        uint64
	sent         time.Time
	pending      []frame.Record
}

func newLink(c io.ReadWriteCloser, e uint64) *link {
	return &link{ReadWriteCloser: c, epoch: e, wake: make(chan struct{}, 1), active: make(chan struct{}, 1), last: time.Now()}
}

// mu serializes state transitions only. No path, origin or policy I/O under mu.
type state struct {
	mu           sync.Mutex
	ctx          context.Context
	cancel       context.CancelFunc
	streams      map[uint32]*Stream
	order        []uint32
	high         uint32
	rr           int
	epoch, drops uint64
	link         *link
	err          error
	closing      bool
	exit         *Server
	owner        string
}

func newState(parent context.Context) *state {
	ctx, cancel := context.WithCancel(parent)
	return &state{ctx: ctx, cancel: cancel, streams: make(map[uint32]*Stream)}
}
func (s *state) signal() {
	if s.link != nil {
		select {
		case s.link.wake <- struct{}{}:
		default:
		}
	}
}
func (s *state) stop(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	s.cancel()
	for _, st := range s.streams {
		st.fail(err)
	}
	clear(s.streams)
	s.order = nil
	old := s.link
	s.link = nil
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
}
func (s *state) attach(l *link, first bool) bool {
	s.mu.Lock()
	if s.err != nil || s.epoch >= l.epoch || s.ctx.Err() != nil || (first && s.high != 0) {
		s.mu.Unlock()
		return false
	}
	old := s.link
	s.link = l
	s.epoch = l.epoch
	for _, st := range s.streams {
		st.cursor = st.base
		st.openSent = false
		st.resetSent = false
		st.finSent = false
		st.wantAck = st.consumed != 0
		s.drops += uint64(len(st.out) + len(st.in))
		st.out = nil
		st.in = nil
	}
	s.mu.Unlock()
	if old != nil {
		// Retire without holding the server registry lock over transport I/O.
		go old.Close()
	}
	return true
}
func (s *state) remove(st *Stream, err error) {
	st.fail(err)
	delete(s.streams, st.id)
	i := slices.Index(s.order, st.id)
	if i >= 0 {
		s.order = slices.Delete(s.order, i, i+1)
	}
}
func (s *state) next(l *link) (r frame.Record, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l != s.link {
		return r, false
	}
	if s.closing {
		r.Kind = frame.Bye
		return r, true
	}
	if len(l.pending) > 0 {
		r = l.pending[0]
		l.pending = l.pending[1:]
		return r, true
	}
	if l.ping != 0 {
		r.Kind = frame.Ping
		r.Pos = l.ping
		l.ping = 0
		return r, true
	}
	// Order first OPENs by increasing ID. No re-dial for a retired ID.
	for _, id := range s.order {
		st := s.streams[id]
		if st.openSent || st.err != nil {
			continue
		}
		if s.exit == nil {
			st.openSent = true
			r.ID = id
			r.Kind = frame.Open
			r.Body = st.spec
			return r, true
		}
		if st.opened {
			st.openSent = true
			r.ID = id
			r.Kind = frame.Opened
			return r, true
		}
	}
	for range s.order {
		s.rr = (s.rr + 1) % len(s.order)
		st := s.streams[s.order[s.rr]]
		if r = st.next(); r.Kind != 0 {
			return r, true
		}
	}
	return r, true
}
func (s *state) apply(l *link, r frame.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.link != l {
		return net.ErrClosed
	}
	if l.epoch != r.Epoch {
		return frame.ErrFrame
	}
	l.last = time.Now()
	reply := func(kind frame.Kind, pos uint64) error {
		if len(l.pending) >= 2*StreamLimit+4 {
			return frame.ErrFrame
		}
		l.pending = append(l.pending, frame.Record{Kind: kind, ID: r.ID, Pos: pos})
		s.signal()
		return nil
	}
	st := s.streams[r.ID]
	switch r.Kind {
	case frame.Ping:
		return reply(frame.Pong, r.Pos)
	case frame.Pong:
		if !l.sent.IsZero() && r.Pos == l.probe {
			sample := time.Since(l.sent)
			delta := sample - l.rtt
			l.jitter += (delta.Abs() - l.jitter) / 4
			l.rtt += delta / 8
			l.sent = time.Time{}
		}
		return nil
	case frame.Bye:
		s.cancel() // retire before a concurrent RESUME can claim the next epoch
		return io.EOF
	case frame.Reset:
		if st != nil {
			s.remove(st, reason(r.Pos))
		}
		return reply(frame.Closed, 0)
	case frame.Closed:
		if st != nil && st.resetSent {
			s.remove(st, net.ErrClosed)
		}
		return nil
	case frame.Open:
		if s.exit == nil {
			return frame.ErrFrame
		}
		n, a, e := frame.ParseTarget(r.Body)
		if e != nil {
			return e
		}
		if st != nil {
			if !bytes.Equal(st.spec, r.Body) {
				return frame.ErrFrame
			}
			if st.opened && st.err == nil {
				return reply(frame.Opened, 0)
			}
			return nil
		}
		if r.ID <= s.high {
			return reply(frame.Reset, frame.Expired)
		}
		s.high = r.ID
		if len(s.streams) >= StreamLimit {
			return reply(frame.Reset, frame.Capacity)
		}
		st = s.create(r.ID, n, a, r.Body)
		go s.exit.bridge(st)
		return nil
	case frame.Opened:
		if s.exit != nil {
			return frame.ErrFrame
		}
		if st != nil && st.err == nil {
			st.opened = true
			st.notify()
			s.signal()
		}
		return nil
	case frame.Ack, frame.Data, frame.Fin, frame.Packet:
		if st == nil || st.err != nil {
			return nil
		}
		return st.incoming(r)
	default:
		return frame.ErrFrame
	}
}
func (s *state) writeLoop(l *link, stop <-chan struct{}) {
	for {
		r, live := s.next(l)
		if !live {
			return
		}
		if r.Kind == 0 {
			select {
			case <-s.ctx.Done():
				return
			case <-l.wake:
			}
			continue
		}
		r.Epoch = l.epoch
		if frame.Write(l, r) != nil {
			return
		}
		if r.Kind == frame.Bye {
			// HTTP/2 writes can still be buffered. Let the server close first.
			select {
			case <-s.ctx.Done():
			case <-stop:
			}
			return
		}
	}
}

// Link lifetime is bounded in both directions. An old reader cannot mutate the
// session once attach has installed another link, even if its read just finished.
func (s *state) run(l *link, timeout time.Duration) error {
	done := make(chan struct{})
	stop := make(chan struct{})
	go func() { defer close(done); defer l.Close(); s.writeLoop(l, stop) }()
	go func() {
		interval := timeout / 3
		if s.exit == nil {
			interval = min(interval, 100*time.Millisecond)
		}
		step := interval
		tick := time.NewTicker(step)
		defer tick.Stop()
		lastProof := time.Now()
		for {
			select {
			case <-stop:
				return
			case <-s.ctx.Done():
				l.Close()
				return
			case <-l.active:
				step = interval
				tick.Reset(step)
			case <-tick.C:
				s.mu.Lock()
				idle := time.Since(l.last)
				limit := timeout
				period := timeout
				if len(s.streams) == 0 {
					// Empty sessions trade detection time for lower idle overhead.
					// A first OPEN wakes the active timer immediately.
					period = max(timeout, 45*time.Second)
					if s.exit != nil {
						period = max(period, 90*time.Second)
					}
					limit = period
					if step != 5*time.Second {
						step = 5 * time.Second
						tick.Reset(step)
					}
				} else if s.exit == nil {
					limit = min(timeout, max(650*time.Millisecond, 4*l.rtt+8*l.jitter))
				}
				// Incoming bytes alone cannot rule out a one-way upstream outage.
				// A proof must return on this epoch before its own deadline.
				if s.link != l || !l.sent.IsZero() && time.Since(l.sent) >= limit {
					s.mu.Unlock()
					l.Close()
					return
				}
				if l.sent.IsZero() && (idle >= limit/3 || time.Since(lastProof) >= period) {
					l.probe++
					l.sent = time.Now()
					lastProof = l.sent
					l.ping = l.probe
					s.signal()
				}
				s.mu.Unlock()
			}
		}
	}()
	defer func() {
		close(stop)
		s.mu.Lock()
		if s.link == l {
			s.link = nil
		}
		s.mu.Unlock()
		select {
		case l.wake <- struct{}{}:
		default:
		}
		l.Close()
		<-done
	}()
	for {
		r, e := frame.Read(l)
		if e != nil {
			return e
		}
		if e = s.apply(l, r); e != nil {
			return e
		}
	}
}
