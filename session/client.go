package session

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	randv2 "math/rand/v2"
	"net"
	"time"

	"github.com/mistgate/mist/frame"
)

// ErrPathRejected marks a failed identity or protocol check on one endpoint.
// Path.Open may wrap it to exclude that endpoint from this connection attempt.
// An explicit refusal of the device or session must instead return ErrRefused.
var ErrPathRejected = errors.New("mist: path rejected")

// defaultRetryBudget is Options.RetryBudget when unset. The exit keeps the
// previous RESUME token valid for the same time after a lost WELCOME.
const defaultRetryBudget = 12 * time.Second

// Path.Open must honor cancellation until Close and return a fresh,
// authenticated stream to the same exit. Close must interrupt concurrent IO.
type Path struct {
	Name string
	Open func(context.Context) (io.ReadWriteCloser, error)
}
type Options struct {
	// MaxStreams caps concurrent streams, including closing ones. A nonpositive
	// value uses DefaultMaxStreams, a larger one is cut to MaxStreamLimit. The
	// exit's own cap also applies. A legacy peer allows at most StreamLimit.
	MaxStreams         int
	OpenTimeout, Stall time.Duration
	// RetryBudget is the total time for one initial connection or recovery,
	// including failed handshakes and time waiting between passes.
	RetryBudget time.Duration
	// HandshakeLimit and HandshakeWindow configure the HTTP client's TLS
	// budget. Native Path implementations own their own handshake policy.
	HandshakeLimit  int
	HandshakeWindow time.Duration
	// Stagger spaces concurrent path opens. Only one sends START or RESUME.
	Stagger time.Duration
	// FailbackDelay is the minimum healthy stay on a backup before checking
	// the preferred path. Zero uses 15s. A negative value disables failback.
	FailbackDelay time.Duration
	// PauseTolerance overrides the automatic one-way TCP pause guard.
	// Zero allows for a 700ms pause plus return time. A positive duration
	// sets a minimum from the first PING (455ms restores the fast policy).
	// The RTT, busy/idle and Stall bounds still apply.
	PauseTolerance time.Duration
	// OnEvent receives completed transitions outside session locks. A slow
	// consumer may miss events; Stats remains authoritative.
	OnEvent func(PathSwitch)
}
type Client struct {
	st      *state
	paths   []Path
	opts    Options
	key     ticket
	proof   clientProof
	next    int
	attempt uint64
	done    chan struct{}
	history []PathHistory // protected by st.mu
	metrics RecoveryStats
	events  chan PathSwitch
	network uint64
}
type Stats struct {
	RecoveryStats
	Path                                 string
	Epoch, DatagramsDropped              uint64
	Streams, Buffered                    int
	StreamLimit                          int
	Negotiated                           bool
	ProtectedResume, DeviceAuthenticated bool
	Connected                            bool
}

func (c *Client) Stats() Stats {
	s := c.st
	s.mu.Lock()
	defer s.mu.Unlock()
	var b int
	for _, st := range s.streams {
		b += st.send.Len() + st.recv.Len()
	}
	return Stats{
		RecoveryStats: c.metrics,
		Path:          s.lastPath, Epoch: s.epoch, DatagramsDropped: s.drops,
		StreamLimit: s.params.limit(), Negotiated: s.params.extended(),
		ProtectedResume: s.protected, DeviceAuthenticated: s.device,
		Streams: len(s.streams), Buffered: b, Connected: s.link != nil,
	}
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
		opts.RetryBudget = defaultRetryBudget
	}
	if opts.Stagger <= 0 {
		opts.Stagger = 250 * time.Millisecond
	}
	if opts.FailbackDelay == 0 {
		opts.FailbackDelay = 15 * time.Second
	}
	c := &Client{history: make([]PathHistory, len(paths)), st: newState(ctx), paths: append([]Path(nil), paths...), opts: opts, done: make(chan struct{})}
	c.clearHistory()
	rand.Read(c.key[:])
	first, err := c.reconnect(nil)
	clear(c.proof.startKey)
	c.proof.startKey = nil
	if err != nil {
		c.st.stop(err)
		return nil, err
	}
	if opts.OnEvent != nil {
		c.events = make(chan PathSwitch, 16)
		go func() {
			for event := range c.events {
				opts.OnEvent(event)
			}
		}()
	}
	go c.loop(first)
	return c, nil
}
func (c *Client) loop(l *link) {
	if c.events != nil {
		defer close(c.events)
	}
	defer close(c.done)
	var burst int
	for {
		connected := time.Now()
		err := c.st.run(l, c.opts.Stall)
		if l.successor != nil {
			l = l.successor
			burst = 0
			continue
		}
		if l.lostAt.IsZero() {
			l.lostAt = time.Now()
			l.cause = CauseTransport
		}
		c.st.mu.Lock()
		closing := c.st.closing
		c.st.mu.Unlock()
		if closing || c.st.ctx.Err() != nil || errors.Is(err, frame.ErrFrame) {
			l.warm.discard()
		}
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
		c.failed(l.index, time.Since(connected))
		if time.Since(connected) >= time.Second {
			burst = 0
		} else {
			burst++
		}
		if burst > 12 {
			// Keep repeated short-lived connections from retrying in lockstep.
			backoff := 100 * time.Millisecond << min(4, burst-13)
			select {
			case <-c.st.ctx.Done():
				l.warm.discard()
				c.st.stop(net.ErrClosed)
				return
			case <-time.After(backoff/2 + randv2.N(backoff/2)):
			}
		}
		l, err = c.reconnect(l)
		if err != nil {
			c.st.stop(err)
			return
		}
	}
}

func (c *Client) reconnect(old *link) (*link, error) {
	deadline := time.Now().Add(c.opts.RetryBudget)
	delay := 50 * time.Millisecond
	excluded := make([]bool, len(c.paths))
	var warm *opening
	if old != nil {
		warm = old.warm
	}
	var rejected []error
	var last error
	for {
		l, err := c.pass(deadline, old, warm, excluded, &rejected, &last)
		warm = nil
		if l != nil || err != nil {
			return l, err
		}
		if time.Until(deadline) <= 0 {
			if last == nil || errors.Is(last, context.DeadlineExceeded) {
				return nil, fmt.Errorf("mist: exhausted paths: %w", context.DeadlineExceeded)
			}
			return nil, fmt.Errorf("mist: exhausted paths: %w: %w", context.DeadlineExceeded, last)
		}
		pause := delay/2 + randv2.N(delay/2)
		delay = min(2*delay, time.Second)
		select {
		case <-c.st.ctx.Done():
			return nil, c.st.ctx.Err()
		case <-time.After(min(pause, time.Until(deadline))):
		}
	}
}

// A REJECT is authoritative even when its reason would otherwise be a
// transient transport error (e.g. Canceled maps to net.ErrClosed).
var errSessionRejected = errors.New("mist: session rejected")

// Only the coordinator writes a session request. Neither a speculative
// open nor a late loser ever has access to a RESUME token.
func (c *Client) commit(f *opening, old *link, returning bool) (*link, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.conn == nil {
		return nil, ErrRefused
	}
	if f.ctx.Err() != nil {
		return nil, f.ctx.Err()
	}
	if c.attempt == math.MaxUint64 {
		return nil, ErrExpired
	}
	transport := f.conn
	start := old == nil
	var err error
	l := newLink(transport, c.attempt+1)
	if !l.validBinding() {
		return nil, ErrPathRejected
	}
	op := frame.Resume
	offer := localSettings(c.opts.MaxStreams, l.settings, l.window)
	if start {
		op = frame.Start
	} else {
		c.st.mu.Lock()
		previous := c.st.params
		mismatch := c.st.protected != (l.binding != nil) || c.st.device != l.device
		c.st.mu.Unlock()
		if mismatch {
			return nil, fmt.Errorf("%w: incompatible authentication", ErrPathRejected)
		}
		if previous.extended() && (!l.settings || offer.intersect(previous) != previous) {
			return nil, fmt.Errorf("%w: incompatible session settings", ErrPathRejected)
		}
		offer = previous
	}
	codec := frame.Codec{Settings: offer.extended()}
	proof := c.proof
	var body []byte
	if l.binding != nil {
		body, err = proof.request(l, op, offer)
		if err != nil {
			return nil, err
		}
		if start {
			c.proof.id, c.proof.startKey = proof.id, proof.startKey
		}
	} else {
		body = offer.appendTo(c.key[:])
	}
	c.attempt++
	sent := time.Now()
	if err = codec.Write(transport, frame.Record{Kind: op, Epoch: c.attempt, Body: body}); err != nil {
		return nil, err
	}
	r, err := codec.Read(transport)
	if err != nil {
		return nil, err
	}
	if r.Epoch != c.attempt {
		return nil, frame.ErrFrame
	}
	if r.Kind == frame.Reject {
		return nil, fmt.Errorf("%w: %w", errSessionRejected, reason(r.Pos))
	}
	if r.Kind != frame.Welcome {
		return nil, frame.ErrFrame
	}
	if l.binding != nil {
		r.Body, err = proof.welcome(l, r.Body)
		if err != nil {
			return nil, err
		}
	}
	if err := l.confirmSettings(offer, r.Body, start); err != nil {
		return nil, err
	}
	if !f.timer.Stop() || !f.stopClose() {
		return nil, context.DeadlineExceeded
	}
	if err := f.ctx.Err(); err != nil {
		transport.Close()
		return nil, err
	}
	l.path = c.paths[f.idx].Name
	l.cancel = f.cancel
	l.client, l.index = c, f.idx
	l.last = time.Now()
	// A handshake shorter than the clock resolution is still a sample.
	l.rtt = max(time.Since(sent), time.Nanosecond)
	// Acknowledge the new token even on an idle session. There is no
	// synchronous wait for PONG. A lost WELCOME never reaches this point.
	if l.binding != nil {
		l.queueProbe()
	}
	c.st.mu.Lock()
	if c.st.closing || !c.st.attachLocked(l, false) {
		c.st.mu.Unlock()
		transport.Close()
		return nil, net.ErrClosed
	}
	c.proof = proof
	c.next = (f.idx + 1) % len(c.paths)
	c.switched(l, old, returning)
	c.st.mu.Unlock()
	return l, nil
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
	conn, _, err := c.dial(ctx, network, addr)
	return conn, err
}

// dial also reports how many streams the session had with this one, or 0 if the
// session had no room for it. ErrCapacity with a count is the exit's refusal.
func (c *Client) dial(ctx context.Context, network, addr string) (conn net.Conn, count int, err error) {
	spec, err := frame.Target(network, addr)
	if err != nil {
		return nil, 0, err
	}
	s := c.st
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if s.err != nil {
		return nil, 0, s.err
	}
	if s.closing {
		return nil, 0, net.ErrClosed
	}
	if len(s.streams) >= s.params.limit() || s.high == math.MaxUint32 {
		return nil, 0, ErrCapacity
	}
	count = len(s.streams) + 1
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
			return nil, count, ctx.Err()
		}
	}
	if st.err != nil {
		return nil, count, st.err
	}
	return st, count, nil
}
