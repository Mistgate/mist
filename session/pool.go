package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	// After a failed attempt the pool opens no other session for this long, nor
	// within this long of the start of one that has ended since. The handshakes
	// come from the budget that the first session needs to recover.
	poolRetry = 30 * time.Second
	// An extra session closes after this many checks without any stream.
	poolCheck       = 15 * time.Second
	poolQuietChecks = 4
)

// Pool opens further sessions to the same exit when every stream of the ones
// it has is taken. To the exit each is an ordinary session of the same device,
// with its own path, epochs and keys, and is subject to the exit's limits.
//
// A stream stays on the session that opened it. New streams fill the first
// session before the next, so an extra one empties and closes after a minute
// without streams. The pool ends with its first session. The loss of an extra
// one ends only the streams it carries.
type Pool struct {
	first *Client
	max   int

	mu       sync.Mutex
	clients  []*Client     // replaced on every change, never modified
	opening  chan struct{} // closed when the current attempt is over
	opened   time.Time     // when the latest extra session began
	retryAt  time.Time
	isClosed bool
}

// NewPool takes over first and holds at most max sessions, including it. The
// others use the paths, credentials, options and TLS handshake budget of first,
// but Options.OnEvent reports first alone. They open only on demand: a pool
// that never runs out of streams is the same on the wire as its first session.
func NewPool(first *Client, max int) *Pool {
	return &Pool{first: first, max: max, clients: []*Client{first}}
}

// DialContext returns ErrCapacity if no session has a free stream and another
// cannot be opened, or if the exit itself refuses a stream that the session
// still had room for. More sessions would not help against the latter, and
// the exit counts each refused stream: pause before trying again.
func (p *Pool) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
scan:
	for {
		p.mu.Lock()
		clients := p.clients
		p.mu.Unlock()
		full := true
		for _, c := range clients {
			conn, room, err := c.dial(ctx, network, addr)
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, ErrCapacity) {
				full = full && !room
				continue
			}
			if c != p.first && c.over() {
				p.drop(c)
				continue scan
			}
			return nil, err
		}
		if !full {
			return nil, ErrCapacity
		}
		ready, err := p.grow(clients)
		if err != nil {
			return nil, err
		}
		select {
		case <-ready:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

var poolChanged = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// grow starts another session unless one is on its way. The caller found all
// of clients full, and looks again once the returned channel is closed.
func (p *Pool) grow(clients []*Client) (<-chan struct{}, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.isClosed {
		return nil, net.ErrClosed
	}
	if p.opening != nil {
		return p.opening, nil
	}
	if len(clients) != len(p.clients) || clients[len(clients)-1] != p.clients[len(clients)-1] {
		return poolChanged, nil
	}
	// While the first session looks for a path, the handshakes are its own.
	if len(clients) >= p.max || time.Now().Before(p.retryAt) || !p.first.Stats().Connected {
		return nil, ErrCapacity
	}
	ready := make(chan struct{})
	p.opening = ready
	go func() {
		defer close(ready)
		opts := p.first.opts
		opts.OnEvent = nil
		c, err := ConnectWith(p.first.st.ctx, p.first.paths, opts)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.opening = nil
		switch {
		case err != nil:
			p.retryAt = time.Now().Add(poolRetry)
		case p.isClosed:
			go c.Close()
		default:
			p.opened = time.Now()
			p.clients = append(p.clients[:len(p.clients):len(p.clients)], c)
			go p.watch(c)
		}
	}()
	return ready, nil
}

func (p *Pool) drop(c *Client) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var rest []*Client
	for _, other := range p.clients {
		if other != c {
			rest = append(rest, other)
		}
	}
	p.clients = rest
	if t := p.opened.Add(poolRetry); t.After(p.retryAt) {
		p.retryAt = t
	}
}

// watch removes an extra session when it ends or is no longer needed.
func (p *Pool) watch(c *Client) {
	defer p.drop(c)
	tick := time.NewTicker(poolCheck)
	defer tick.Stop()
	var seen uint32
	quiet := 0
	for {
		select {
		case <-c.done:
			return
		case <-tick.C:
		}
		c.st.mu.Lock()
		if len(c.st.streams) != 0 || c.st.high != seen {
			quiet, seen = 0, c.st.high
		} else {
			quiet++
		}
		retire := quiet >= poolQuietChecks
		if retire {
			// Under the same lock as the check: a dial that comes now
			// fails with ErrClosed and starts over without this session.
			c.st.closing = true
		}
		c.st.mu.Unlock()
		if retire {
			p.drop(c)
			c.Close()
			return
		}
	}
}

// Sessions returns the statistics of every session, the first one first.
func (p *Pool) Sessions() []Stats {
	p.mu.Lock()
	clients := p.clients
	p.mu.Unlock()
	all := make([]Stats, len(clients))
	for i, c := range clients {
		all[i] = c.Stats()
	}
	return all
}

// NetworkChanged calls Client.NetworkChanged on every session.
func (p *Pool) NetworkChanged() {
	p.mu.Lock()
	clients := p.clients
	p.retryAt = time.Time{}
	p.mu.Unlock()
	for _, c := range clients {
		c.NetworkChanged()
	}
}

// Done is closed when the first session has ended.
func (p *Pool) Done() <-chan struct{} { return p.first.done }

// Close ends every session. The extra ones say BYE before the first, whose
// end would cut them off and leave their streams on the exit until ResumeTTL.
func (p *Pool) Close() error {
	p.mu.Lock()
	p.isClosed = true
	clients := p.clients
	p.mu.Unlock()
	var wg sync.WaitGroup
	for _, c := range clients {
		if c != p.first {
			wg.Go(func() { c.Close() })
		}
	}
	wg.Wait()
	return p.first.Close()
}

func (c *Client) over() bool {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	return c.st.closing || c.st.err != nil
}
