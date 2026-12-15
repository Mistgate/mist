package session

import (
	"context"
	"git.mistgate.app/mistgate/mist/frame"
	"io"
	"net"
	"sync"
	"time"
)

type ServerConfig struct {
	// Dial must enforce egress policy, including DNS and the resolved IP.
	Dial                      func(ctx context.Context, principal, network, address string) (net.Conn, error)
	Traffic                   func(principal string, up, down int64)
	Allow                     func(principal string) bool
	MaxSessions, PerPrincipal int
	ResumeTTL, MaxAge, Stall  time.Duration
}
type ticket [32]byte
type entry struct {
	st          *state
	expiry, age *time.Timer
}
type Server struct {
	cfg    ServerConfig
	mu     sync.Mutex
	live   map[ticket]*entry
	closed bool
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
	if cfg.Stall < 30*time.Millisecond {
		cfg.Stall = 15 * time.Second
	}
	return &Server{cfg: cfg, live: make(map[ticket]*entry)}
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

func (s *Server) claim(id ticket, owner string, r frame.Record, l *link) (*entry, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || owner == "" || s.cfg.Dial == nil {
		return nil, frame.Refused
	}
	e := s.live[id]
	if e == nil {
		if r.Kind != frame.Start {
			return nil, frame.Expired
		}
		if len(s.live) >= s.cfg.MaxSessions {
			return nil, frame.Capacity
		}
		n := 0
		for _, other := range s.live {
			if other.st.owner == owner {
				n++
			}
		}
		if n >= s.cfg.PerPrincipal {
			return nil, frame.Capacity
		}
		st := newState(context.Background())
		st.owner = owner
		st.exit = s
		e = &entry{st: st}
		s.live[id] = e
		e.age = time.AfterFunc(s.cfg.MaxAge, func() { s.retire(id, e, 0) })
	} else if e.st.owner != owner {
		return nil, frame.Expired
	}
	// With an unconfirmed first handshake no application stream can yet
	// exist. Repeating START is permitted only while no stream was opened.
	// Check this condition under the same lock as installing the link.
	if !e.st.attach(l, r.Kind == frame.Start) {
		return nil, frame.Expired
	}
	if e.expiry != nil {
		e.expiry.Stop()
		e.expiry = nil
	}
	return e, 0
}

// Serve accepts exactly one pre-authenticated, ordered, full duplex path.
// Cancellation must unblock reads and writes. The session outlives this call.
func (s *Server) Serve(ctx context.Context, owner string, p io.ReadWriteCloser) {
	defer p.Close()
	cancel := context.AfterFunc(ctx, func() { p.Close() })
	defer cancel()
	t := time.AfterFunc(5*time.Second, func() { p.Close() })
	defer t.Stop()
	r, err := frame.Read(p)
	if err != nil || r.Kind != frame.Start && r.Kind != frame.Resume || ctx.Err() != nil {
		return
	}
	reject := func(code uint64) { frame.Write(p, frame.Record{Kind: frame.Reject, Epoch: r.Epoch, Pos: code}) }
	if s.cfg.Allow != nil && !s.cfg.Allow(owner) {
		reject(frame.Refused)
		return
	}
	id := ticket(r.Body)
	l := newLink(p, r.Epoch)
	e, code := s.claim(id, owner, r, l)
	if e == nil {
		reject(code)
		return
	}
	if s.cfg.Allow != nil && !s.cfg.Allow(owner) {
		s.retire(id, e, 0)
		return
	}
	err = frame.Write(p, frame.Record{Kind: frame.Welcome, Epoch: r.Epoch})
	t.Stop()
	if err == nil {
		err = e.st.run(l, s.cfg.Stall)
	}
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
	if e.st.ctx.Err() != nil || err == frame.ErrFrame {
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
			n, e := src.Read(buf)
			if n > 0 || e == nil && st.target.network == "udp" {
				if st.target.network == "udp" && n > frame.MaxPacket {
					session.mu.Lock()
					session.drops++
					session.mu.Unlock()
					continue
				}
				m, werr := dst.Write(buf[:n])
				if s.cfg.Traffic != nil && m > 0 {
					if up {
						s.cfg.Traffic(session.owner, int64(m), 0)
					} else {
						s.cfg.Traffic(session.owner, 0, int64(m))
					}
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
					return half.CloseWrite()
				}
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
