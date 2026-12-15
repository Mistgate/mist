// Package session multiplexes independent connections over one replaceable,
// ordered, end-to-end authenticated path. Endpoints keep unacknowledged TCP bytes.
package session

import (
	"bytes"
	"context"
	"errors"
	"git.mistgate.app/mistgate/mist/frame"
	"io"
	"net"
	"os"
	"time"
)

const (
	Window      = 128 << 10
	StreamLimit = 16
	packetSlots = 16
)

var (
	ErrCapacity = errors.New("mist: capacity reached")
	ErrExpired  = errors.New("mist: session unavailable")
	ErrRefused  = errors.New("mist: destination refused")
	ErrOrigin   = errors.New("mist: origin lost")
	ErrPacket   = errors.New("mist: datagram too large")
)

func reason(code uint64) error {
	switch code {
	case frame.Refused:
		return ErrRefused
	case frame.Capacity:
		return ErrCapacity
	case frame.Expired:
		return ErrExpired
	case frame.OriginLost:
		return ErrOrigin
	case frame.Canceled:
		return net.ErrClosed
	}
	return frame.ErrFrame
}

type address struct{ network, addr string }

func (a address) Network() string { return a.network }
func (a address) String() string  { return a.addr }

// Stream is a logical net.Conn. CloseWrite sends an ordered FIN. Close
// aborts the stream, including outstanding writes, and frees the peer socket.
type Stream struct {
	s                                                 *state
	id                                                uint32
	target                                            address
	spec                                              []byte
	ctx                                               context.Context
	cancel                                            context.CancelFunc
	changed                                           chan struct{}
	readBy, writeBy                                   time.Time
	opened, openSent                                  bool
	err                                               error
	reset                                             uint64
	resetSent                                         bool
	send, recv                                        bytes.Buffer
	base, cursor, received, consumed, sentHigh        uint64
	lastWasAck, wantAck, localFin, finSent, remoteFin bool
	out, in                                           [][]byte
	txSeq, rxSeq                                      uint64
}

func (s *state) create(id uint32, n, a string, spec []byte) *Stream {
	ctx, cancel := context.WithCancel(s.ctx)
	st := &Stream{s: s, id: id, target: address{n, a}, spec: spec, ctx: ctx, cancel: cancel, changed: make(chan struct{})}
	if len(s.streams) == 0 && s.link != nil {
		select {
		case s.link.active <- struct{}{}:
		default:
		}
	}
	s.streams[id] = st
	s.order = append(s.order, id)
	return st
}
func (st *Stream) notify() { close(st.changed); st.changed = make(chan struct{}) }
func (st *Stream) fail(err error) {
	if st.err != nil {
		return
	}
	st.err = err
	st.cancel()
	st.notify()
	st.send = bytes.Buffer{}
	st.recv = bytes.Buffer{}
	st.in = nil
	st.out = nil
}
func (st *Stream) abort(code uint64) {
	if st.err != nil {
		return
	}
	st.fail(reason(code))
	st.reset = code
	st.s.signal()
}
func (st *Stream) wait(deadline time.Time) error {
	ch := st.changed
	st.s.mu.Unlock()
	defer st.s.mu.Lock()
	if deadline.IsZero() {
		<-ch
		return nil
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-t.C:
		// Recheck the latest deadline under lock in the caller.
		return nil
	}
}

func (st *Stream) Read(b []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if st.err != nil {
			return 0, st.err
		}
		if !st.readBy.IsZero() && !time.Now().Before(st.readBy) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(b) == 0 {
			return 0, nil
		}
		if st.target.network == "udp" {
			if len(st.in) > 0 {
				p := st.in[0]
				st.in[0] = nil
				st.in = st.in[1:]
				return copy(b, p), nil
			}
		} else {
			if st.recv.Len() > 0 {
				n, _ := st.recv.Read(b)
				st.consumed += uint64(n)
				st.wantAck = true
				s.signal()
				return n, nil
			}
			if st.remoteFin {
				return 0, io.EOF
			}
		}
		if e := st.wait(st.readBy); e != nil {
			return 0, e
		}
	}
}
func (st *Stream) Write(b []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for {
		if st.err != nil {
			return total, st.err
		}
		if st.localFin {
			return total, net.ErrClosed
		}
		if !st.writeBy.IsZero() && !time.Now().Before(st.writeBy) {
			return total, os.ErrDeadlineExceeded
		}
		if st.target.network == "udp" {
			if len(b) > frame.MaxPacket {
				return 0, ErrPacket
			}
			if len(st.out) >= packetSlots || s.link == nil {
				s.drops++
				return len(b), nil
			}
			st.out = append(st.out, bytes.Clone(b))
			s.signal()
			return len(b), nil
		}
		if len(b) == 0 {
			return total, nil
		}
		n := min(len(b), Window-st.send.Len())
		if n == 0 {
			if e := st.wait(st.writeBy); e != nil {
				return total, e
			}
			continue
		}
		st.send.Write(b[:n])
		total += n
		b = b[n:]
		s.signal()
	}
}
func (st *Stream) CloseWrite() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.err != nil {
		return st.err
	}
	if st.target.network == "udp" {
		return errors.ErrUnsupported
	}
	st.localFin = true
	st.notify()
	st.s.signal()
	return nil
}
func (st *Stream) Close() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	st.abort(frame.Canceled)
	return nil
}
func (st *Stream) LocalAddr() net.Addr                { return address{"mist", "local"} }
func (st *Stream) RemoteAddr() net.Addr               { return st.target }
func (st *Stream) SetDeadline(t time.Time) error      { return st.deadline(t, true, true) }
func (st *Stream) SetReadDeadline(t time.Time) error  { return st.deadline(t, true, false) }
func (st *Stream) SetWriteDeadline(t time.Time) error { return st.deadline(t, false, true) }
func (st *Stream) deadline(t time.Time, r, w bool) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.err != nil {
		return st.err
	}
	if r {
		st.readBy = t
	}
	if w {
		st.writeBy = t
	}
	st.notify()
	return nil
}

// next emits at most one frame per round. The returned payload is immutable
// even when a concurrent ACK frees send storage during a network write.
func (st *Stream) next() (r frame.Record) {
	r.ID = st.id
	if st.reset != 0 {
		if !st.resetSent {
			r.Kind = frame.Reset
			r.Pos = st.reset
			st.resetSent = true
		}
		return
	}
	if !st.openSent || !st.opened {
		return
	}
	if st.target.network == "udp" {
		if len(st.out) > 0 {
			st.txSeq++
			r.Kind = frame.Packet
			r.Pos = st.txSeq
			r.Body = st.out[0]
			st.out[0] = nil
			st.out = st.out[1:]
		}
		return
	}
	dataReady := st.cursor-st.base < uint64(st.send.Len()) || (st.localFin && !st.finSent)
	if st.wantAck && (!st.lastWasAck || !dataReady) {
		st.lastWasAck = true
		st.wantAck = false
		r.Kind = frame.Ack
		r.Pos = st.consumed
		return
	}
	st.lastWasAck = false
	buf := st.send.Bytes()[int(st.cursor-st.base):]
	if len(buf) > 0 {
		r.Kind = frame.Data
		r.Pos = st.cursor
		r.Body = bytes.Clone(buf[:min(frame.MaxData, len(buf))])
		st.cursor += uint64(len(r.Body))
		st.sentHigh = max(st.sentHigh, st.cursor)
	} else if st.localFin && !st.finSent {
		st.finSent = true
		r.Kind = frame.Fin
		r.Pos = st.cursor
	}
	return
}
func (st *Stream) incoming(r frame.Record) error {
	if !st.opened {
		return frame.ErrFrame
	}
	if st.target.network == "udp" {
		if r.Kind != frame.Packet {
			return frame.ErrFrame
		}
		if r.Pos <= st.rxSeq {
			return nil
		}
		st.rxSeq = r.Pos
		if len(st.in) == packetSlots {
			st.s.drops++
			return nil
		}
		st.in = append(st.in, r.Body)
		st.notify()
		return nil
	}
	switch r.Kind {
	case frame.Data:
		end := r.Pos + uint64(len(r.Body))
		if r.Pos > st.received || end-min(end, st.consumed) > Window || st.remoteFin && end > st.received {
			return frame.ErrFrame
		}
		if end > st.received {
			st.recv.Write(r.Body[st.received-r.Pos:])
			st.received = end
			st.notify()
		}
		if r.Pos < st.consumed {
			st.wantAck = true
			st.s.signal()
		}
	case frame.Ack:
		if r.Pos > st.sentHigh || r.Pos < st.base {
			return frame.ErrFrame
		}
		if r.Pos > st.base {
			st.send.Next(int(r.Pos - st.base))
			st.base = r.Pos
			st.cursor = max(st.cursor, st.base)
			st.notify()
			st.s.signal()
		}
	case frame.Fin:
		if r.Pos != st.received {
			return frame.ErrFrame
		}
		st.remoteFin = true
		st.notify()
	default:
		return frame.ErrFrame
	}
	return nil
}
