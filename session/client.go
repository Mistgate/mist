package session

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"git.mistgate.app/mistgate/mist/frame"
	"io"
	"math"
	"net"
	"time"
)

// Path.Open must honor cancellation until Close and return a fresh,
// authenticated stream to the same exit. Close must interrupt concurrent IO.
type Path struct {
	Name string
	Open func(context.Context) (io.ReadWriteCloser, error)
}
type Options struct {
	OpenTimeout, Stall, RetryBudget time.Duration
}
type Client struct {
	st      *state
	paths   []Path
	opts    Options
	key     ticket
	next    int
	attempt uint64
	done    chan struct{}
}
type Stats struct {
	Path                    string
	Epoch, DatagramsDropped uint64
	Streams, Buffered       int
	Connected               bool
}

func (c *Client) Stats() Stats {
	s := c.st
	s.mu.Lock()
	defer s.mu.Unlock()
	var b int
	for _, st := range s.streams {
		b += st.send.Len() + st.recv.Len()
	}
	r := Stats{Epoch: s.epoch, DatagramsDropped: s.drops, Streams: len(s.streams), Buffered: b, Connected: s.link != nil}
	if s.epoch != 0 {
		r.Path = c.paths[(s.epoch-1)%uint64(len(c.paths))].Name
	}
	return r
}
func Connect(ctx context.Context, paths []Path) (*Client, error) {
	return ConnectWith(ctx, paths, Options{})
}
func ConnectWith(ctx context.Context, paths []Path, opts Options) (*Client, error) {
	if len(paths) == 0 || len(paths) > 16 {
		return nil, ErrRefused
	}
	for _, p := range paths {
		if p.Open == nil {
			return nil, ErrRefused
		}
	}
	if opts.Stall < 30*time.Millisecond {
		opts.Stall = 2500 * time.Millisecond
	}
	if opts.OpenTimeout <= 0 {
		opts.OpenTimeout = 3 * time.Second
	}
	if opts.RetryBudget <= 0 {
		opts.RetryBudget = 12 * time.Second
	}
	c := &Client{st: newState(ctx), paths: append([]Path(nil), paths...), opts: opts, done: make(chan struct{})}
	rand.Read(c.key[:])
	first, cancel, err := c.reconnect(true)
	if err != nil {
		c.st.stop(err)
		return nil, err
	}
	go c.loop(first, cancel)
	return c, nil
}
func (c *Client) loop(l *link, cancel context.CancelFunc) {
	defer close(c.done)
	var burst int
	for {
		connected := time.Now()
		err := c.st.run(l, c.opts.Stall)
		cancel()
		c.st.mu.Lock()
		closing := c.st.closing
		c.st.mu.Unlock()
		if closing || c.st.ctx.Err() != nil {
			c.st.stop(net.ErrClosed)
			return
		}
		if errors.Is(err, frame.ErrFrame) {
			c.st.stop(err)
			return
		}
		// WELCOME alone is not proof of a usable path. A flapping peer
		// cannot force an unbounded sequence of immediate handshakes.
		if time.Since(connected) >= time.Second {
			burst = 0
		} else {
			burst++
		}
		if burst > 12 {
			select {
			case <-c.st.ctx.Done():
				c.st.stop(net.ErrClosed)
				return
			case <-time.After(100 * time.Millisecond << min(4, burst-13)):
			}
		}
		l, cancel, err = c.reconnect(false)
		if err != nil {
			c.st.stop(err)
			return
		}
	}
}
func (c *Client) reconnect(start bool) (*link, context.CancelFunc, error) {
	deadline := time.Now().Add(c.opts.RetryBudget)
	var last error
	for k := 0; k < max(2, 2*len(c.paths)); k++ {
		if k >= len(c.paths) {
			select {
			case <-c.st.ctx.Done():
				return nil, nil, c.st.ctx.Err()
			case <-time.After(min(100*time.Millisecond, time.Until(deadline))):
			}
		}
		budget := min(time.Until(deadline), c.opts.OpenTimeout)
		if budget <= 0 || c.attempt == math.MaxUint64 {
			break
		}
		p := c.paths[c.next]
		c.next = (c.next + 1) % len(c.paths)
		c.attempt++
		ctx, cancel := context.WithCancel(c.st.ctx)
		timer := time.AfterFunc(budget, cancel)
		transport, err := p.Open(ctx)
		if err == nil && transport == nil {
			err = ErrRefused
		}
		if err == nil {
			stop := context.AfterFunc(ctx, func() { transport.Close() })
			op := frame.Resume
			if start {
				op = frame.Start
			}
			sent := time.Now()
			err = frame.Write(transport, frame.Record{Kind: op, Epoch: c.attempt, Body: c.key[:]})
			if err == nil {
				var r frame.Record
				r, err = frame.Read(transport)
				if err == nil {
					switch {
					case r.Epoch != c.attempt:
						err = frame.ErrFrame
					case r.Kind == frame.Reject:
						err = reason(r.Pos)
					case r.Kind != frame.Welcome:
						err = frame.ErrFrame
					}
				}
			}
			if !timer.Stop() && err == nil {
				err = context.DeadlineExceeded
			}
			stop()
			if err == nil {
				l := newLink(transport, c.attempt)
				l.rtt = time.Since(sent)
				if c.st.attach(l, false) {
					return l, cancel, nil
				}
				err = net.ErrClosed
			}
			transport.Close()
		}
		timer.Stop()
		cancel()
		last = err
		if c.st.ctx.Err() != nil {
			return nil, nil, c.st.ctx.Err()
		}
		if errors.Is(err, ErrExpired) || errors.Is(err, ErrCapacity) || errors.Is(err, ErrRefused) || errors.Is(err, frame.ErrFrame) {
			return nil, nil, err
		}
	}
	if last == nil {
		last = context.DeadlineExceeded
	}
	return nil, nil, fmt.Errorf("mist: exhausted paths: %w", last)
}
func (c *Client) Done() <-chan struct{} { return c.done }
func (c *Client) Close() error {
	c.st.mu.Lock()
	c.st.closing = true
	live := c.st.link != nil
	c.st.signal()
	c.st.mu.Unlock()
	if live {
		select {
		case <-c.done:
			return nil
		case <-time.After(250 * time.Millisecond):
		}
	}
	c.st.stop(net.ErrClosed)
	<-c.done
	return nil
}
func (c *Client) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	spec, err := frame.Target(network, addr)
	if err != nil {
		return nil, err
	}
	s := c.st
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	if s.closing {
		return nil, net.ErrClosed
	}
	if len(s.streams) >= StreamLimit || s.high == math.MaxUint32 {
		return nil, ErrCapacity
	}
	s.high++
	st := s.create(s.high, network, addr, spec)
	s.signal()
	for st.err == nil && !st.opened {
		ch := st.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-ch:
		}
		s.mu.Lock()
		if ctx.Err() != nil {
			st.abort(frame.Canceled)
			return nil, ctx.Err()
		}
	}
	if st.err != nil {
		return nil, st.err
	}
	return st, nil
}
