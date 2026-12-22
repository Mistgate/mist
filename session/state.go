package session

import (
	"bytes"
	"context"
	"github.com/mistgate/mist/frame"
	"io"
	"net"
	"slices"
	"sync"
	"time"
)

type link struct {
	probing
	client *Client
	index  int
	// Written by monitor and consumed by the client loop after monitor exits.
	warm      *opening
	successor *link
	cause     SwitchCause
	lostAt    time.Time
	path      string
	window    bool
	settings  bool
	params    settings
	device    bool
	binding   []byte
	cancel    context.CancelFunc
	io.ReadWriteCloser
	epoch        uint64
	wake, active chan struct{}
	last         time.Time
	ping         uint64
	rtt, jitter  time.Duration
	probe        uint64
	sent         time.Time
	closeThrough uint32
	replayCost   int
	pending      []frame.Record
}

// Cancel the path before waiting for a transport close. An HTTP/2 body
// can be waiting on a write lock held by a blocked network operation.
func (l *link) Close() error {
	if l.cancel != nil {
		l.cancel()
	}
	return l.ReadWriteCloser.Close()
}

func newLink(c io.ReadWriteCloser, e uint64) *link {
	l := &link{ReadWriteCloser: c, epoch: e, wake: make(chan struct{}, 1), active: make(chan struct{}, 1), last: time.Now()}
	l.lastProbe = l.last
	if negotiated, ok := c.(interface{ MistWindow() bool }); ok {
		l.window = negotiated.MistWindow()
	}
	if negotiated, ok := c.(interface{ MistSettings() bool }); ok {
		l.settings = negotiated.MistSettings()
	}
	if a, ok := c.(interface{ MistDevice() bool }); ok {
		l.device = a.MistDevice()
	}
	if a, ok := c.(interface{ MistResumeBinding() []byte }); ok {
		l.binding = a.MistResumeBinding()
	}
	return l
}

// mu serializes state transitions only. No path, origin or policy I/O under mu.
type state struct {
	mu                           sync.Mutex
	ctx                          context.Context
	cancel                       context.CancelFunc
	params                       settings
	protected, device, confirmed bool
	streams                      map[uint32]*Stream
	order                        []*Stream // by ID; the scheduler walks it for every frame
	high                         uint32
	rr                           int
	lastPacket, lastShort        uint32
	shortGap                     int
	controlRun, packetRun        int
	lastReply                    bool
	epoch, drops                 uint64
	lastPath                     string // epochs count actual attempts, which may skip rejected paths
	link                         *link
	err                          error
	closing                      bool
	exit                         *Server
	owner                        string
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
	if s.exit != nil {
		s.exit.streams.give(s.owner, len(s.streams))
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
	defer s.mu.Unlock()
	return s.attachLocked(l, first)
}

// The server also holds its registry lock when validating a resume proof,
// spending its token, and installing the replacement link.
func (s *state) attachLocked(l *link, first bool) bool {
	if s.err != nil || s.epoch >= l.epoch || s.ctx.Err() != nil || (first && s.high != 0) ||
		(s.epoch != 0 && (s.protected != (l.binding != nil) || s.device != l.device || !first && s.params != l.params)) {
		return false
	}
	old := s.link
	s.link = l
	s.params = l.params
	s.protected, s.device, s.confirmed = l.binding != nil, l.device, false
	s.epoch = l.epoch
	s.lastPath = l.path
	replaying := !first && s.exit != nil
	for _, st := range s.streams {
		if replaying && st.err == nil {
			st.prepareReplay()
			l.replayCost++
		}
		st.cursor = st.base
		st.flow.resetPath()
		st.openSent = false
		st.resetSent = false
		st.finSent = false
		st.wantAck = st.consumed != 0
		s.drops += uint64(len(st.out) + len(st.in))
		st.out = nil
		st.in = nil
	}
	l.replayCost = (l.replayCost + replayGroup - 1) / replayGroup
	if old != nil {
		// Retire without holding the server registry lock over transport I/O.
		go old.Close()
	}
	return true
}
func (s *state) remove(st *Stream, err error) {
	st.fail(err)
	delete(s.streams, st.id)
	if s.exit != nil {
		s.exit.streams.give(s.owner, 1)
	}
	i := slices.Index(s.order, st)
	if i >= 0 {
		s.order = slices.Delete(s.order, i, i+1)
	}
}

// Bound priority in records, not time. Four full PACKETs add at most 8 KiB
// of payload before the next ordinary turn. A blocked path can still delay
// every class. Only local probes and graceful shutdown bypass these limits.
const (
	controlBurst = 4
	packetBurst  = 4
)

func (s *state) next(l *link) (r frame.Record, ok bool) {
	return s.nextRecord(l, nil)
}

func (s *state) nextRecord(l *link, enc *frame.Encoder) (r frame.Record, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l != s.link {
		return r, false
	}
	if s.closing {
		// IDs increase and no new stream can open during Close. Flush at
		// most one ACK per stream so concurrent reads cannot postpone BYE.
		for _, st := range s.order {
			if st.id > l.closeThrough && st.wantAck && !st.resetSent {
				l.closeThrough = st.id
				return st.ack(), true
			}
		}
		r.Kind = frame.Bye
		return r, true
	}
	if l.ping != 0 {
		r.Kind = frame.Ping
		r.Pos = l.ping
		l.ping = 0
		return r, true
	}

	// First OPENs stay in increasing ID order. Rotate *ready* UDP
	// streams separately so one busy socket cannot monopolize priority.
	var opening, packet, short *Stream
	var now time.Time
	for _, st := range s.order {
		if len(st.out) > 0 {
			if now.IsZero() {
				now = time.Now()
			}
			s.expirePackets(&st.out, now)
		}
		if !st.openSent {
			if opening == nil && st.err == nil && (s.exit == nil || st.opened) {
				opening = st
			}
			continue
		}
		// Give a small TCP message at most one priority turn per three
		// ordinary turns. Rotate across request streams independently.
		if s.shortGap == 0 && st.opened && st.target.network == "tcp" && st.err == nil && st.send.Len() <= 1024 &&
			st.cursor-st.base < uint64(min(st.send.Len(), st.sendAllowance())) &&
			(short == nil || short.id <= s.lastShort && st.id > s.lastShort) {
			short = st
		}
		if len(st.out) > 0 && st.opened && (packet == nil || packet.id <= s.lastPacket && st.id > s.lastPacket) {
			packet = st
		}
	}
	if opening == nil && len(l.pending) == 0 || s.controlRun >= controlBurst {
		if r = s.nextPayload(packet, short, enc); r.Kind != 0 {
			s.controlRun = 0
			return r, true
		}
	}

	// Alternate a busy FIFO of replies with new opens. Both classes
	// must progress even with a peer continuously requesting PONGs.
	s.controlRun = min(s.controlRun+1, controlBurst)
	// A queued CLOSED frees a slot the peer still counts. An OPEN sent
	// before it can be refused with Capacity on a full session.
	if len(l.pending) > 0 && (opening == nil || !s.lastReply || slices.ContainsFunc(l.pending, isClosed)) {
		s.lastReply = true
		r = l.pending[0]
		if len(l.pending) == 1 {
			l.pending = nil
		} else {
			l.pending[0] = frame.Record{}
			l.pending = l.pending[1:]
		}
		return r, true
	}
	if opening != nil {
		s.lastReply = false
		opening.openSent = true
		r.ID, r.Kind = opening.id, frame.Opened
		if s.exit == nil {
			r.Kind, r.Body = frame.Open, opening.spec
		}
		return r, true
	}
	s.controlRun, s.packetRun = 0, 0
	return r, true
}

func isClosed(r frame.Record) bool { return r.Kind == frame.Closed }

// Called with s.mu held. Keep normal round-robin turns for TCP (including
// ACK/WINDOW and FIN) and RESET of either stream type.
func (s *state) nextPayload(packet, short *Stream, enc *frame.Encoder) frame.Record {
	if packet == nil || s.packetRun >= packetBurst {
		if short != nil && s.shortGap == 0 {
			if r := short.nextRecord(enc); r.Kind != 0 {
				s.lastShort = short.id
				s.shortGap = 3
				return r
			}
		}
		s.shortGap = max(0, s.shortGap-1)
		for range s.order {
			s.rr = (s.rr + 1) % len(s.order)
			st := s.order[s.rr]
			if len(st.out) != 0 {
				continue // datagrams use their own cursor
			}
			if r := st.nextRecord(enc); r.Kind != 0 {
				s.packetRun = 0
				return r
			}
		}
	}
	if packet != nil {
		s.packetRun = min(s.packetRun+1, packetBurst)
		s.lastPacket = packet.id
		return packet.nextRecord(enc)
	}
	return frame.Record{}
}
func (s *state) apply(l *link, r frame.Record) error {
	s.mu.Lock()
	var down int64
	defer func() {
		s.mu.Unlock()
		if down > 0 && s.exit != nil && s.exit.cfg.Traffic != nil {
			s.exit.cfg.Traffic(s.owner, 0, down)
		}
	}()
	if s.link != l {
		return net.ErrClosed
	}
	if l.epoch != r.Epoch {
		return frame.ErrFrame
	}
	st := s.streams[r.ID]
	if s.exit != nil && !s.allowControl(l, r, st) {
		// Drop this path. Its owner keeps the same budget after RESUME.
		return ErrCapacity
	}
	if r.Kind >= frame.Optional && l.params.extended() {
		return nil // No effect on liveness or stream state.
	}
	if r.Kind == frame.Window && !l.window {
		return frame.ErrFrame
	}
	// The first client record is only sent after accepting WELCOME.
	// This closes the lost-response retry window under the same lock as attach.
	if s.protected && s.exit != nil {
		s.confirmed = true
	}
	l.last = time.Now()
	reply := func(kind frame.Kind, pos uint64) error {
		if len(l.pending) >= s.params.replyLimit() {
			return frame.ErrFrame
		}
		l.pending = append(l.pending, frame.Record{Kind: kind, ID: r.ID, Pos: pos})
		s.signal()
		return nil
	}
	switch r.Kind {
	case frame.Ping:
		return reply(frame.Pong, r.Pos)
	case frame.Pong:
		l.acceptPong(r.Pos)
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
		if e == frame.ErrNumericHost && st == nil {
			s.high = max(s.high, r.ID)
			return reply(frame.Reset, frame.Refused)
		}
		if e != nil {
			// A framed OPEN with an invalid destination belongs to its
			// own ID. Do not let a retry reuse that ID for another dial.
			if st != nil {
				st.abort(frame.Protocol)
				return nil
			}
			s.high = max(s.high, r.ID)
			return reply(frame.Reset, frame.Protocol)
		}
		if n == "tcp" {
			s.measureRTT(l)
		}
		if st != nil {
			if !bytes.Equal(st.spec, r.Body) {
				st.abort(frame.Protocol)
				return nil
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
		if len(s.streams) >= s.params.limit() || !s.exit.dials.Allow(s.owner) ||
			!s.exit.streams.take(s.owner, s.exit.cfg.Limits.Streams) {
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
	case frame.Ack, frame.Data, frame.Fin, frame.Packet, frame.Window:
		if st == nil || st.err != nil {
			return nil
		}
		base, received := st.base, st.received
		err := st.incoming(r)
		if err == frame.ErrFrame {
			// Header, role, epoch and negotiated capabilities have been
			// validated. Only this stream violated its sequence or credit.
			// Retain the tombstone until CLOSED so RESET survives RESUME.
			st.abort(frame.Protocol)
			return nil
		}
		if err != nil {
			return err
		}
		if l.client != nil && (st.received > received || st.base > base) {
			l.progressAt(l.last)
		}
		if r.Kind == frame.Data && st.received-received >= 4096 || r.Kind == frame.Packet {
			l.lastPayload = l.last
		}
		if r.Kind == frame.Ack {
			// base survives RESUME and advances only on a validated ACK.
			down = int64(st.base - base)
			if down > 0 && !l.sent.IsZero() && st.base > l.floor[st.id] {
				l.proved()
			}
		}
		return nil
	default:
		return frame.ErrFrame
	}
}
func (s *state) writeLoop(l *link, stop <-chan struct{}) {
	var enc frame.Encoder
	for {
		r, live := s.nextRecord(l, &enc)
		if !live {
			return
		}
		if r.Kind == 0 {
			if enc.Flush(l) != nil {
				return
			}
			select {
			case <-s.ctx.Done():
				return
			case <-l.wake:
			}
			continue
		}
		r.Epoch = l.epoch
		if enc.Queue(r) {
			continue
		}
		if r.Kind == frame.Ping {
			if enc.Flush(l) != nil {
				return
			}
			if !s.beginProbe(l, r.Pos) {
				continue
			}
		}
		if enc.Write(l, r) != nil {
			return
		}
		if r.Kind == frame.Fin {
			s.finWritten(l, r.ID)
		}
		// UDP has no ACK. Count a payload only after its complete frame
		// was written, excluding packets discarded by the local queue.
		if r.Kind == frame.Packet && len(r.Body) > 0 && s.exit != nil && s.exit.cfg.Traffic != nil {
			s.exit.cfg.Traffic(s.owner, 0, int64(len(r.Body)))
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
	watched := make(chan struct{})
	go func() { defer close(watched); s.monitor(l, timeout, stop) }()
	defer func() {
		close(stop)
		<-watched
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
	codec := frame.Decoder{Codec: frame.Codec{Extensions: l.params.extended()}}
	for {
		r, e := codec.Read(l)
		if e != nil {
			return e
		}
		if e = s.apply(l, r); e != nil {
			return e
		}
	}
}
