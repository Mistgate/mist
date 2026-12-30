package session

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Two full sessions of MaxStreamLimit take all the streams that an exit
	// allows one device by default. Every other session would also compete
	// with the first one for handshakes after a common loss of the network.
	poolSize = 2
	// After a failed attempt the pool opens no other session for this long, nor
	// within this long of the start of one that has ended since. The handshakes
	// come from the budget that the first session needs to recover.
	poolRetry = 30 * time.Second
	// An extra session closes after this many checks without any stream.
	poolCheck       = 15 * time.Second
	poolQuietChecks = 4
	// How often a session being opened makes sure that the first one is up.
	poolYield = 100 * time.Millisecond
)

// Pool opens a second session to the same exit when every stream of the first
// is taken. To the exit it is an ordinary session of the same device, with its
// own path, epochs and keys, and is subject to the exit's limits.
//
// A stream stays on the session that opened it. New streams fill the first
// session before the extra one, which closes after about a minute without
// streams. The pool ends with its first session. The loss of the extra one
// ends only the streams it carries.
type Pool struct {
	first *Client

	mu       sync.Mutex
	clients  []*Client     // replaced on every change, never modified
	changing chan struct{} // closed once the session being opened or retired is
	opened   time.Time     // when the latest extra session began
	retryAt  time.Time
	isClosed bool
	used     atomic.Bool    // the extra session has opened a stream since the last check
	extras   sync.WaitGroup // attempts, and extra sessions until they end
}

// NewPool takes over first. The extra session uses the paths, credentials,
// options and TLS handshake budget of first, but Options.OnEvent reports first
// alone. It opens only on demand: a pool that never runs out of streams is the
// same on the wire as its first session.
func NewPool(first *Client) *Pool {
	p := &Pool{first: first, clients: []*Client{first}}
	go func() {
		<-first.done
		p.Close()
	}()
	return p
}

// DialContext returns ErrCapacity if no session has a free stream and another
// cannot be opened, or if the exit itself refuses a stream that the session
// still had room for. The latter opens no session: the exit is short of streams,
// and it counts each refused one, so pause before trying again. The pool does
// ask another open session if the refused stream was above the first 64 of its
// session, where the exit has a separate reserve.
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
				if c != p.first {
					p.used.Store(true)
				}
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, ErrCapacity) {
				if room && c.streams() < DefaultMaxStreams {
					return nil, ErrCapacity
				}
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
	if p.changing != nil {
		return p.changing, nil
	}
	if len(clients) != len(p.clients) || clients[len(clients)-1] != p.clients[len(clients)-1] {
		return poolChanged, nil
	}
	// While the first session looks for a path, the handshakes are its own.
	// See also open.
	if len(clients) >= poolSize || time.Now().Before(p.retryAt) || !p.first.Stats().Connected {
		return nil, ErrCapacity
	}
	ready := make(chan struct{})
	p.changing = ready
	// Not a child of the first session: the end of that one must leave the
	// others time for BYE.
	ctx, cancel := context.WithCancel(context.WithoutCancel(p.first.st.ctx))
	p.extras.Go(func() { p.open(ctx, cancel, ready) })
	return ready, nil
}

func (p *Pool) open(ctx context.Context, cancel context.CancelFunc, ready chan struct{}) {
	defer cancel()
	go func() {
		tick := time.NewTicker(poolYield)
		defer tick.Stop()
		for {
			select {
			case <-ready:
				return
			case <-tick.C:
				if p.first.Stats().Connected {
					continue
				}
				p.mu.Lock()
				if p.changing == ready { // not once it carries streams
					cancel()
				}
				p.mu.Unlock()
				return
			}
		}
	}()
	opts := p.first.opts
	opts.OnEvent = nil
	c, err := ConnectWith(ctx, p.first.paths, opts)
	p.mu.Lock()
	p.changing = nil
	stale := p.isClosed || ctx.Err() != nil
	if err != nil || stale {
		p.retryAt = time.Now().Add(poolRetry)
	} else {
		p.opened = time.Now()
		p.clients = append(p.clients[:len(p.clients):len(p.clients)], c)
	}
	p.mu.Unlock()
	close(ready)
	if err != nil {
		return
	}
	if stale {
		c.Close()
		return
	}
	p.watch(c)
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
	quiet := 0
	for {
		select {
		case <-c.done:
			return
		case <-tick.C:
		}
		used := p.used.Swap(false)
		gone := make(chan struct{})
		p.mu.Lock()
		c.st.mu.Lock()
		if used || len(c.st.streams) != 0 {
			quiet = 0
		} else {
			quiet++
		}
		retire := quiet >= poolQuietChecks
		if retire {
			// Under the same lock as the check: a dial that comes now
			// fails with ErrClosed and starts over without this session.
			c.st.closing = true
			// The next session waits until this one has said BYE or lost
			// its link. In the latter case the exit forgets it by ResumeTTL.
			if p.changing == nil {
				p.changing = gone
			}
		}
		c.st.mu.Unlock()
		p.mu.Unlock()
		if retire {
			p.drop(c)
			c.Close()
			p.mu.Lock()
			if p.changing == gone {
				p.changing = nil
			}
			p.mu.Unlock()
			close(gone)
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

// NetworkChanged calls Client.NetworkChanged on every session. The pause after
// a failed one ends too.
func (p *Pool) NetworkChanged() {
	p.mu.Lock()
	clients := p.clients
	p.retryAt = time.Time{}
	p.mu.Unlock()
	for _, c := range clients {
		c.NetworkChanged()
	}
}

// Done is closed when the first session has ended. The others then close too.
func (p *Pool) Done() <-chan struct{} { return p.first.done }

// Close ends every session. One that is only being opened is given up once the
// first is gone, and the exit may keep it, without streams, until ResumeTTL.
func (p *Pool) Close() error {
	p.mu.Lock()
	p.isClosed = true
	clients := p.clients
	p.mu.Unlock()
	for _, c := range clients {
		if c != p.first {
			go c.Close()
		}
	}
	err := p.first.Close()
	p.extras.Wait()
	return err
}

func (c *Client) streams() int {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	return len(c.st.streams)
}

func (c *Client) over() bool {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	return c.st.closing || c.st.err != nil
}
