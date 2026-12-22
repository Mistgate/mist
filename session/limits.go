package session

import (
	"bytes"
	"sync"

	"github.com/mistgate/mist/frame"
	"github.com/mistgate/mist/internal/limit"
)

// Limits apply to the authenticated principal across every session and
// reconnect on one Server. Nonpositive values use bounded defaults. The four
// rate defaults below grow in proportion to ServerConfig.MaxStreams above 64.
type Limits struct {
	DialRate, DialBurst       int // new origin connections per second and burst (20, 128)
	ControlRate, ControlBurst int // control tokens per second and burst (200, 2048)
	// Streams and StreamsPerGroup bound one device and one group across their
	// sessions. The defaults are 64 per session allowed by PerPrincipal (512)
	// and PerGroup, or MaxStreams if that is larger. A bigger session limit
	// does not by itself let a device or an account take more of the exit.
	Streams, StreamsPerGroup int
	// ExtraStreams bounds the streams above 64 in every session of the
	// Server together (1024). One group gets at most half of them. The first
	// 64 streams of a session never draw on it, so an ordinary client does
	// not notice when it runs out. Allow 128 KiB of memory for each. This is
	// not a bound on the memory of the first 64 streams of every session.
	ExtraStreams int
	// Group maps a device to its account. Called outside locks before
	// admission. If nil, each device is its own group. Empty denies access.
	Group    func(principal string) string
	PerGroup int // concurrent sessions per group, default MaxSessions
	// Reserve the last slots for groups with no live session (MaxSessions/8).
	Reserved int
	// Retained disconnected sessions still consume global and group slots.
	MaxDetached      int // default half of MaxSessions, at least one
	DetachedPerGroup int // one full device, bounded by MaxDetached
}

func (s *Server) initLimits() {
	c := &s.cfg.Limits
	// A larger session must be able to open and replay all of its streams.
	streams := localSettings(s.cfg.MaxStreams, true, false).limit()
	scale := (streams + DefaultMaxStreams - 1) / DefaultMaxStreams
	if c.DialRate <= 0 {
		c.DialRate = 20 * scale
	}
	if c.DialBurst <= 0 {
		c.DialBurst = 128 * scale
	}
	if c.ControlRate <= 0 {
		c.ControlRate = 200 * scale
	}
	if c.ControlBurst <= 0 {
		// A full device can re-announce every active stream and repeat
		// its ACKs on B without receiving any intervening time credit.
		c.ControlBurst = 4 * 8 * DefaultMaxStreams * scale
	}
	if c.Streams <= 0 {
		c.Streams = max(s.cfg.PerPrincipal*DefaultMaxStreams, streams)
	}
	if c.PerGroup <= 0 {
		c.PerGroup = s.cfg.MaxSessions
	}
	if c.StreamsPerGroup <= 0 {
		c.StreamsPerGroup = max(c.PerGroup*DefaultMaxStreams, streams)
	}
	if c.ExtraStreams <= 0 {
		c.ExtraStreams = 1024
	}
	if c.Reserved <= 0 {
		c.Reserved = s.cfg.MaxSessions / 8
	}
	c.Reserved = min(c.Reserved, s.cfg.MaxSessions-1)
	if c.MaxDetached <= 0 {
		c.MaxDetached = max(1, s.cfg.MaxSessions/2)
	}
	if c.DetachedPerGroup <= 0 {
		c.DetachedPerGroup = min(s.cfg.PerPrincipal, c.MaxDetached)
	}
	// Bounded retry memory also covers rapid close/reopen and new identities.
	n := max(4096, s.cfg.MaxSessions)
	s.dials = limit.New[string](c.DialRate, c.DialBurst, n)
	s.controls = limit.New[string](c.ControlRate, c.ControlBurst, n)
}

// Open streams across sessions. The lock is taken under a session lock and
// holds only that of the dial table, which is a leaf.
type streamCount struct {
	mu             sync.Mutex
	device, groups map[string]int
	extra          int // streams above the default in their session
	groupExtra     map[string]int
}

func extraStreams(n int) int { return max(0, n-DefaultMaxStreams) }

// Caller holds the lock of the session, which has not added the stream yet.
func (s *Server) takeStream(st *state) bool {
	c := &s.streams
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.device[st.owner] >= s.cfg.Limits.Streams || c.groups[st.group] >= s.cfg.Limits.StreamsPerGroup {
		return false
	}
	pool := s.cfg.Limits.ExtraStreams
	extra := len(st.streams) >= DefaultMaxStreams
	if extra && (c.extra >= pool || c.groupExtra[st.group] >= (pool+1)/2) {
		return false
	}
	// Last, so that a client waiting for a free place keeps its dial budget.
	if !s.dials.Allow(st.owner) {
		return false
	}
	if extra {
		c.extra++
		c.groupExtra[st.group]++
	}
	c.device[st.owner]++
	c.groups[st.group]++
	return true
}

// Caller holds the lock of the session, which has not dropped them yet.
func (s *Server) giveStreams(st *state, n int) {
	c := &s.streams
	c.mu.Lock()
	defer c.mu.Unlock()
	if extra := extraStreams(len(st.streams)) - extraStreams(len(st.streams)-n); extra > 0 {
		c.extra -= extra
		if c.groupExtra[st.group] -= extra; c.groupExtra[st.group] <= 0 {
			delete(c.groupExtra, st.group)
		}
	}
	if c.device[st.owner] -= n; c.device[st.owner] <= 0 {
		delete(c.device, st.owner)
	}
	if c.groups[st.group] -= n; c.groups[st.group] <= 0 {
		delete(c.groups, st.group)
	}
}

// Caller holds the registry lock. Reattaching an existing session never
// needs an additional slot, even in a full registry.
func (s *Server) admit(owner, group string) bool {
	if len(s.live) >= s.cfg.MaxSessions {
		return false
	}
	var device, account int
	for _, e := range s.live {
		if e.st.owner == owner {
			device++
		}
		if e.group == group {
			account++
		}
	}
	c := s.cfg.Limits
	return device < s.cfg.PerPrincipal && account < c.PerGroup &&
		(account == 0 || len(s.live) < s.cfg.MaxSessions-c.Reserved)
}

// Do not evict an active session or a different device's retained state
// when a path disappears. Retire only the newcomer if the pool is full.
func (s *Server) retain(group string) bool {
	var total, account int
	for _, e := range s.live {
		if e.expiry != nil {
			total++
			if e.group == group {
				account++
			}
		}
	}
	c := s.cfg.Limits
	return total < c.MaxDetached && account < c.DetachedPerGroup
}

// Only an accepted RESUME can reannounce previously known streams. One
// token covers at most four streams with one identical OPEN, one repeated
// nonzero ACK and one repeated FIN each. No credit for new streams, new
// destinations, tiny WINDOW updates or another copy in the same epoch.
const replayGroup = 4

type replayMask uint8

const (
	replayOpen replayMask = 1 << iota
	replayAck
	replayFin
)

func (st *Stream) prepareReplay() {
	st.replay = replayOpen
	if st.base != 0 {
		st.replay |= replayAck
	}
	if st.remoteFin {
		st.replay |= replayFin
	}
}

func (st *Stream) takeReplay(r frame.Record) bool {
	switch r.Kind {
	case frame.Open:
		if st.replay&replayOpen != 0 {
			st.replay &^= replayOpen
			return bytes.Equal(st.spec, r.Body)
		}
	case frame.Ack:
		if st.replay&replayAck != 0 {
			// A progressing ACK also ends eligibility. Its new position
			// must never become a discounted duplicate on this path.
			st.replay &^= replayAck
			return st.base == r.Pos
		}
	case frame.Fin:
		if st.replay&replayFin != 0 {
			st.replay &^= replayFin
			return st.received == r.Pos
		}
	}
	return false
}

func (s *state) allowControl(l *link, r frame.Record, st *Stream) bool {
	if st != nil && st.err == nil && st.replay != 0 && st.takeReplay(r) {
		if l.replayCost == 0 {
			return true
		}
		// Pay once, on the first actual replay, from the same bucket
		// shared across every session and path for this device. An
		// explicitly smaller burst keeps ordinary per-frame accounting.
		if l.replayCost <= s.exit.cfg.Limits.ControlBurst {
			if !s.exit.controls.AllowN(s.owner, l.replayCost) {
				return false
			}
			l.replayCost = 0
			return true
		}
	}
	return !controlWork(r, st) || s.exit.controls.Allow(s.owner)
}

// Account for control work that can be driven independently of payload.
// Real progress (including a busy receiver's ACKs and credit updates) must
// not be limited to a few hundred frames/s.
func controlWork(r frame.Record, st *Stream) bool {
	switch r.Kind {
	case frame.Bye:
		return false
	case frame.Data, frame.Packet:
		return st == nil || st.err != nil
	case frame.Ack:
		return st == nil || st.err != nil || r.Pos <= st.base
	case frame.Window:
		// An honest receiver grants at least a quarter of a window larger
		// than the base. Tiny steps would make every WINDOW free work.
		return st == nil || st.err != nil || r.Pos < st.flow.txLimit+uint64(st.s.params.base()/4)
	default:
		return true
	}
}
