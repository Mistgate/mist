package session

import (
	"github.com/mistgate/mist/frame"
	"github.com/mistgate/mist/internal/limit"
)

// Limits apply to the authenticated principal across every session and
// reconnect on one Server. Nonpositive values use bounded defaults.
type Limits struct {
	DialRate, DialBurst       int // new origin connections per second and burst (20, 128)
	ControlRate, ControlBurst int // control records per second and burst (200, 2048)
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
	if c.DialRate <= 0 {
		c.DialRate = 20
	}
	if c.DialBurst <= 0 {
		c.DialBurst = 128
	}
	if c.ControlRate <= 0 {
		c.ControlRate = 200
	}
	if c.ControlBurst <= 0 {
		// A full device can re-announce every active stream and repeat
		// its ACKs on B without receiving any intervening time credit.
		c.ControlBurst = 4 * 8 * DefaultMaxStreams
	}
	if c.PerGroup <= 0 {
		c.PerGroup = s.cfg.MaxSessions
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
