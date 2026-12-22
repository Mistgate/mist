package session

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/mistgate/mist/frame"
	"github.com/mistgate/mist/internal/limit"
)

type ServerConfig struct {
	Limits Limits
	// OnResumeReuse is called outside locks after revoking a session for
	// proven reuse of a spent token. Only the authenticated device ID is
	// provided. The callback must return promptly and may run concurrently.
	OnResumeReuse func(principal string)
	// Dial must enforce egress policy, including DNS and the resolved IP.
	// TCP origins needing a FIN to produce a response require CloseWrite.
	// Without it the bridge stops writing but allows reads until EOF or Close.
	Dial func(ctx context.Context, principal, network, address string) (net.Conn, error)
	// Traffic reports bytes written to the origin (up) and newly acknowledged
	// TCP bytes (down). UDP down counts payload written to the active path.
	// Calls can overlap and must return promptly to avoid stalling the path.
	Traffic func(principal string, up, down int64)
	// Allow is the legacy policy. A false result always denies access.
	Allow func(principal string) bool
	// CheckAccess runs before and after ownership is claimed. Return nil
	// to allow, ErrRefused to deny, or another error if the policy store
	// is unavailable. An outage never grants access or sends a REJECT.
	// Both checks must pass if Allow is also set. Honor the handshake
	// deadline and expect concurrent calls outside the session locks.
	CheckAccess               func(ctx context.Context, principal string) error
	MaxSessions, PerPrincipal int
	// MaxStreams limits active and closing streams per session. A nonpositive
	// value uses DefaultMaxStreams, a larger one is cut to MaxStreamLimit. A
	// client gets more than the default only if it asks for it. A legacy peer
	// allows at most StreamLimit. Even an idle stream costs the exit up to 65 KiB.
	MaxStreams int
	// MaxAge is a hard limit from START (default 24h). RESUME does not
	// extend it. Expiry closes all streams without a renewal or warning.
	ResumeTTL, MaxAge, Stall time.Duration
	// StreamIdleTimeout expires a TCP or UDP stream with no payload
	// progress. Zero selects 15 minutes. A negative value disables idle
	// expiry, but does not disable cleanup of fully closed streams.
	StreamIdleTimeout time.Duration
}
type ticket [32]byte
type entry struct {
	group       string
	proof       *serverProof
	st          *state
	expiry, age *time.Timer
}
type Server struct {
	dials, controls *limit.Table[string]
	streams         streamCount
	cfg             ServerConfig
	mu              sync.Mutex
	live            map[ticket]*entry
	closed          bool
	reuses          uint64
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 64
	}
	if cfg.PerPrincipal <= 0 {
		cfg.PerPrincipal = 8
	}
	if cfg.ResumeTTL <= 0 {
		cfg.ResumeTTL = 20 * time.Second
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 24 * time.Hour
	}
	if cfg.StreamIdleTimeout == 0 {
		cfg.StreamIdleTimeout = 15 * time.Minute
	}
	if cfg.Stall < 30*time.Millisecond {
		cfg.Stall = 15 * time.Second
	}
	s := &Server{cfg: cfg, live: make(map[ticket]*entry), streams: streamCount{device: make(map[string]int), groups: make(map[string]int), groupExtra: make(map[string]int)}}
	s.initLimits()
	return s
}
func (s *Server) Counts() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]int)
	for _, e := range s.live {
		m[e.st.owner]++
	}
	return m
}
func (s *Server) remove(id ticket, e *entry) {
	if e.age != nil {
		e.age.Stop()
	}
	if e.expiry != nil {
		e.expiry.Stop()
	}
	delete(s.live, id)
}
func (s *Server) retire(id ticket, e *entry, epoch uint64) {
	s.mu.Lock()
	if s.live[id] != e {
		s.mu.Unlock()
		return
	}
	if epoch != 0 {
		e.st.mu.Lock()
		newer := e.st.epoch != epoch || e.st.link != nil
		e.st.mu.Unlock()
		if newer {
			s.mu.Unlock()
			return
		}
	}
	s.remove(id, e)
	s.mu.Unlock()
	e.st.stop(ErrExpired)
}
func (s *Server) end(principal string, all bool) int {
	s.mu.Lock()
	if all {
		s.closed = true
	}
	var list []*state
	for id, e := range s.live {
		if all || e.st.owner == principal {
			s.remove(id, e)
			list = append(list, e.st)
		}
	}
	s.mu.Unlock()
	for _, st := range list {
		st.stop(ErrExpired)
	}
	return len(list)
}
func (s *Server) Kick(principal string) int { return s.end(principal, false) }
func (s *Server) Close() error              { s.end("", true); return nil }

// ResumeReuses counts verified reuse events, excluding invalid requests
// and lost-WELCOME retries. It does not expose session material.
func (s *Server) ResumeReuses() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reuses
}

func (s *Server) claim(id ticket, owner string, kind frame.Kind, l *link, q proofRequest, params []byte) (*entry, *serverProof, uint64) {
	if owner == "" {
		return nil, nil, frame.Refused
	}
	group := owner
	if f := s.cfg.Limits.Group; f != nil {
		group = f(owner)
		if group == "" {
			return nil, nil, frame.Refused
		}
	}
	var initial *serverProof
	if kind == frame.Start && l.binding != nil {
		initial = newServerProof(l, id, q, params)
		if initial == nil {
			return nil, nil, frame.Expired
		}
	}
	var revoked *state
	s.mu.Lock()
	defer func() {
		s.mu.Unlock()
		if revoked != nil {
			revoked.stop(ErrExpired)
			if f := s.cfg.OnResumeReuse; f != nil {
				f(owner)
			}
		}
	}()
	if s.closed || s.cfg.Dial == nil {
		return nil, nil, frame.Refused
	}
	e := s.live[id]
	if e == nil {
		if kind != frame.Start {
			return nil, nil, frame.Expired
		}
		if !s.admit(owner, group) {
			return nil, nil, frame.Capacity
		}
		st := newState(context.Background())
		st.owner, st.group = owner, group
		st.exit = s
		e = &entry{st: st, proof: initial, group: group}
		s.live[id] = e
		e.age = time.AfterFunc(s.cfg.MaxAge, func() { s.retire(id, e, 0) })
	} else if e.st.owner != owner || e.group != group || (e.proof != nil) != (l.binding != nil) {
		return nil, nil, frame.Expired
	}
	// Validate the proof and settings, transfer ownership and spend the
	// token as one transition. No failed check can advance the epoch.
	st := e.st
	st.mu.Lock()
	defer st.mu.Unlock()
	// Only the initial, still empty and unconfirmed START can be
	// replaced. Require possession of the ephemeral key for this ID.
	if initial != nil && st.epoch != 0 && (len(q.retrySig) == 0 || st.confirmed || st.high != 0 || st.epoch != e.proof.initialEpoch) {
		return nil, nil, frame.Expired
	}
	var result proofResult
	now := time.Now()
	if kind == frame.Resume && e.proof != nil {
		if st.device != l.device || st.params != l.params {
			return nil, nil, frame.Expired
		}
		result = e.proof.verify(st, l, id, q, params, now)
		switch result {
		case invalidProof:
			return nil, nil, frame.Expired
		case reusedToken:
			s.remove(id, e)
			s.reuses++
			st.cancel()
			revoked = st
			return nil, nil, frame.Expired
		}
	}
	if !st.attachLocked(l, kind == frame.Start) {
		return nil, nil, frame.Expired
	}
	if initial != nil {
		e.proof = initial
	}
	if kind == frame.Resume && e.proof != nil {
		e.proof.rotate(result, q.issued, now)
	}
	if e.expiry != nil {
		e.expiry.Stop()
		e.expiry = nil
	}
	return e, e.proof, 0
}

func (s *Server) checkAccess(ctx context.Context, owner string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.cfg.Allow != nil && !s.cfg.Allow(owner) {
		return ErrRefused
	}
	if check := s.cfg.CheckAccess; check != nil {
		if err := check(ctx, owner); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Serve accepts exactly one pre-authenticated, ordered, full duplex path.
// Cancellation must unblock reads and writes. The session outlives this call.
func (s *Server) Serve(ctx context.Context, owner string, p io.ReadWriteCloser) {
	defer p.Close()
	cancel := context.AfterFunc(ctx, func() { p.Close() })
	defer cancel()
	handshake, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	stop := context.AfterFunc(handshake, func() { p.Close() })
	defer stop()
	l := newLink(p, 0)
	codec := frame.Codec{Settings: l.settings}
	r, err := codec.Read(p)
	if err != nil || r.Kind != frame.Start && r.Kind != frame.Resume || ctx.Err() != nil {
		return
	}
	reject := func(code uint64) { frame.Write(p, frame.Record{Kind: frame.Reject, Epoch: r.Epoch, Pos: code}) }
	if err := s.checkAccess(handshake, owner); err != nil {
		if errors.Is(err, ErrRefused) {
			reject(frame.Refused)
		}
		return
	}
	id := ticket(r.Body)
	l.epoch = r.Epoch
	if !l.validBinding() {
		reject(frame.Expired)
		return
	}
	params := r.Body[len(id):]
	var q proofRequest
	if l.binding != nil {
		q, params, err = readProof(params)
		if err != nil {
			reject(frame.Expired)
			return
		}
	}
	if l.selectSettings(s.cfg.MaxStreams, r.Kind, params) != nil {
		if l.binding != nil {
			reject(frame.Expired)
		} else {
			reject(frame.Protocol)
		}
		return
	}
	e, proof, code := s.claim(id, owner, r.Kind, l, q, params)
	if e == nil {
		reject(code)
		return
	}
	if err := s.checkAccess(handshake, owner); err != nil {
		// A temporary failure after claim is a lost WELCOME. Detach
		// only our epoch and keep its usual retry window and expiry.
		denied := errors.Is(err, ErrRefused)
		s.detach(id, e, l, denied)
		if denied {
			reject(frame.Refused)
		}
		return
	}
	var welcome []byte
	if proof != nil {
		welcome = proof.welcome(id, l)
	} else {
		welcome = l.params.appendTo(nil)
	}
	err = codec.Write(p, frame.Record{Kind: frame.Welcome, Epoch: r.Epoch, Body: welcome})
	stop()
	finish()
	if err == nil {
		err = e.st.run(l, s.cfg.Stall)
	}
	s.detach(id, e, l, errors.Is(err, frame.ErrFrame))
}

func (s *Server) detach(id ticket, e *entry, l *link, terminal bool) {
	s.mu.Lock()
	if s.live[id] != e {
		s.mu.Unlock()
		return
	}
	e.st.mu.Lock()
	if e.st.link == l {
		e.st.link = nil
	}
	current := e.st.epoch == l.epoch
	e.st.mu.Unlock()
	if !current {
		s.mu.Unlock()
		return
	}
	if e.st.ctx.Err() != nil || terminal || !s.retain(e.group) {
		s.remove(id, e)
		s.mu.Unlock()
		e.st.stop(ErrExpired)
		return
	}
	e.expiry = time.AfterFunc(s.cfg.ResumeTTL, func() { s.retire(id, e, l.epoch) })
	s.mu.Unlock()
}

func (s *Server) bridge(st *Stream) {
	session := st.s
	ctx, cancel := context.WithTimeout(st.ctx, 10*time.Second)
	conn, err := s.cfg.Dial(ctx, session.owner, st.target.network, st.target.addr)
	if err == nil {
		err = ctx.Err()
	}
	cancel()
	session.mu.Lock()
	if err != nil || conn == nil {
		st.abort(frame.Refused)
		session.mu.Unlock()
		if conn != nil {
			conn.Close()
		}
		return
	}
	if st.err != nil {
		session.mu.Unlock()
		conn.Close()
		return
	}
	st.opened = true
	if d := s.cfg.StreamIdleTimeout; d > 0 {
		st.armCleanup(d)
	}
	session.signal()
	session.mu.Unlock()
	defer conn.Close()
	stop := context.AfterFunc(st.ctx, func() { conn.Close() })
	defer stop()
	// The pump owns any bytes read from Stream until the origin has accepted
	// them or failed. A path loss does not cancel either pump.
	copyOne := func(dst io.Writer, src io.Reader, up bool) error {
		buf := make([]byte, frame.MaxData)
		for {
			var n int
			var e error
			if up && st.target.network == "tcp" {
				n, e = st.read(buf, true)
			} else {
				n, e = src.Read(buf)
			}
			if n > 0 || e == nil && st.target.network == "udp" {
				if st.target.network == "udp" && n > frame.MaxPacket {
					session.mu.Lock()
					session.drops++
					session.mu.Unlock()
					continue
				}
				m, werr := dst.Write(buf[:n])
				// Do not let a client's graceful Close cancel a blocked
				// origin write after an early ACK. The application cannot
				// write this buffer again even if RESUME replays DATA.
				if up && st.target.network == "tcp" && m > 0 && m <= n {
					session.mu.Lock()
					if st.err == nil {
						st.consume(m)
					}
					session.mu.Unlock()
				}
				if up && s.cfg.Traffic != nil && m > 0 {
					s.cfg.Traffic(session.owner, int64(m), 0)
				}
				if werr != nil {
					return werr
				}
				if n != m {
					return io.ErrShortWrite
				}
			}
			if e == io.EOF && st.target.network == "tcp" {
				if half, ok := dst.(interface{ CloseWrite() error }); ok {
					if err := half.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
						return err
					}
				}
				// Closing the whole connection here would discard a pending reply.
				return nil
			}
			if e != nil {
				return e
			}
		}
	}
	done := make(chan error, 2)
	go func() { done <- copyOne(conn, st, true) }()
	go func() { done <- copyOne(st, conn, false) }()
	for range 2 {
		if err := <-done; err != nil {
			session.mu.Lock()
			st.abort(frame.OriginLost)
			session.mu.Unlock()
			conn.Close()
		}
	}
}
