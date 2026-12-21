package session

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/mistgate/mist/frame"
)

// A successful preparation includes transport authentication only. Its server
// is still waiting for the first session record and has no session ownership.
type opening struct {
	idx       int
	ctx       context.Context
	cancel    context.CancelFunc
	timer     *time.Timer
	ready     chan struct{}
	conn      io.ReadWriteCloser
	stopClose func() bool
	err       error
}

func (c *Client) prepare(idx int, budget time.Duration) *opening {
	ctx, cancel := context.WithCancel(c.st.ctx)
	f := &opening{idx: idx, ctx: ctx, cancel: cancel, ready: make(chan struct{}), timer: time.AfterFunc(budget, cancel)}
	go func() {
		defer close(f.ready)
		f.conn, f.err = c.paths[idx].Open(ctx)
		if f.conn != nil {
			f.stopClose = context.AfterFunc(ctx, func() { f.conn.Close() })
		}
	}()
	return f
}

func (f *opening) discard() {
	if f != nil {
		f.timer.Stop()
		f.cancel()
	}
}

// A verified session denial is authoritative on a planned return too.
// Certificate and endpoint errors remain local to the candidate path.
func terminalHandshake(err error) bool {
	return errors.Is(err, ErrExpired) || errors.Is(err, ErrCapacity) ||
		errors.Is(err, ErrRefused) || errors.Is(err, frame.ErrFrame) || errors.Is(err, errSessionRejected)
}

// pass races only the transport phase. An immediate failure starts the next
// candidate without waiting for the stagger. A single coordinator serializes
// the session phase, including retries of a lost WELCOME.
func (c *Client) pass(deadline time.Time, old *link, warm *opening, excluded []bool, rejected *[]error, last *error) (*link, error) {
	pending := make(map[int]*opening)
	defer func() {
		for _, f := range pending {
			f.discard()
		}
	}()
	ready := make(chan *opening, len(c.paths))
	watch := func(f *opening) {
		pending[f.idx] = f
		go func() { <-f.ready; ready <- f }()
	}
	if warm != nil {
		watch(warm)
	}
	order := c.order()
	queue := order[:0]
	for _, idx := range order {
		if !excluded[idx] && (warm == nil || warm.idx != idx) {
			queue = append(queue, idx)
		}
	}
	end := time.NewTimer(time.Until(deadline))
	defer end.Stop()
	tick := time.NewTimer(c.opts.Stagger)
	defer tick.Stop()
	launch := func() {
		if len(queue) > 0 && time.Until(deadline) > 0 {
			idx := queue[0]
			queue = queue[1:]
			watch(c.prepare(idx, min(c.opts.OpenTimeout, time.Until(deadline))))
			tick.Reset(c.opts.Stagger)
		}
	}
	if warm == nil {
		launch()
	}
	for len(pending) > 0 {
		select {
		case <-c.st.ctx.Done():
			return nil, c.st.ctx.Err()
		case <-end.C:
			return nil, nil
		case <-tick.C:
			launch()
		case f := <-ready:
			if time.Until(deadline) <= 0 {
				return nil, nil
			}
			delete(pending, f.idx)
			var l *link
			var err error
			if len(queue) == 0 || f.err != nil {
				l, err = c.commit(f, old, false)
			} else {
				// WELCOME may stall after the transport has succeeded.
				// Keep staggering opens, but wait for this single bounded
				// handshake before any other candidate can use the session.
				finished := make(chan struct{})
				go func() {
					l, err = c.commit(f, old, false)
					close(finished)
				}()
			wait:
				for {
					select {
					case <-finished:
						break wait
					case <-tick.C:
						launch()
					}
				}
			}
			if err == nil {
				return l, nil
			}
			f.discard()
			if cause := c.st.ctx.Err(); cause != nil {
				return nil, cause
			}
			c.failed(f.idx, 0)
			switch {
			case terminalHandshake(err):
				return nil, err
			case errors.Is(err, ErrPathRejected):
				excluded[f.idx] = true
				*rejected = append(*rejected, err)
				if len(*rejected) == len(c.paths) {
					return nil, errors.Join((*rejected)...)
				}
			default:
				*last = err
			}
			launch()
		}
	}
	return nil, nil
}
