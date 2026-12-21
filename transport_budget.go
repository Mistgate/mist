package mist

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/mistgate/mist/session"
)

// ErrHandshakeLimit is temporary. Skip this candidate immediately so a
// different endpoint can still recover without waiting for a window reset.
var ErrHandshakeLimit = errors.New("mist: endpoint handshake budget exhausted")

type handshakePeer struct{ serverName, peer string }

type handshakeBudget struct {
	mu            sync.Mutex
	attempts      map[handshakePeer][]time.Time
	limit         int
	window, stall time.Duration
}

func newHandshakeBudget(opts session.Options) *handshakeBudget {
	if opts.HandshakeLimit <= 0 {
		opts.HandshakeLimit = 6
	}
	if opts.HandshakeWindow <= 0 {
		opts.HandshakeWindow = 5 * time.Second
	}
	return &handshakeBudget{
		attempts: make(map[handshakePeer][]time.Time),
		limit:    opts.HandshakeLimit, window: opts.HandshakeWindow, stall: opts.Stall,
	}
}

// A rolling window avoids two back-to-back bursts on a clock boundary. Keep
// at most 64 active destinations even if DNS rotates IPs on every path open.
func (b *handshakeBudget) allow(key handshakePeer) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for k, starts := range b.attempts {
		for len(starts) != 0 && now.Sub(starts[0]) >= b.window {
			starts = starts[1:]
		}
		if len(starts) == 0 {
			delete(b.attempts, k)
		} else {
			b.attempts[k] = starts
		}
	}
	starts := b.attempts[key]
	if len(starts) >= b.limit || len(starts) == 0 && len(b.attempts) >= 64 {
		return false
	}
	b.attempts[key] = append(starts, now)
	return true
}

// Skip even the TCP connect if the direct target is known to be exhausted.
// The definitive check still runs atomically after the socket is connected.
func (b *handshakeBudget) exhausted(key handshakePeer) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	starts := b.attempts[key]
	return len(starts) >= b.limit && time.Since(starts[0]) < b.window
}

func endpointHost(host string) string {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().WithZone("").String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

func (b *handshakeBudget) install(path context.Context, tr *http.Transport, host string) {
	sni := host
	if cfg := tr.TLSClientConfig; cfg != nil && cfg.ServerName != "" {
		sni = cfg.ServerName
	}
	sni = endpointHost(sni)
	if _, err := netip.ParseAddr(sni); err == nil {
		sni = "" // crypto/tls omits SNI for IP literals
	}
	host = endpointHost(host)
	_, literalErr := netip.ParseAddr(host)
	direct := literalErr == nil && tr.Proxy == nil && tr.DialContext == nil && tr.Dial == nil
	wrap := func(dial dialFunc, legacy func(string, string) (net.Conn, error), opaqueTLS bool) dialFunc {
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			// net/http decouples dials from canceled requests for pool
			// reuse. This pool belongs only to one path attempt.
			if err := path.Err(); err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			stop := context.AfterFunc(path, cancel)
			defer stop()
			key := handshakePeer{sni, host}
			// A TLS hook can send ClientHello before returning a socket.
			// Charge it by authority up front, even if the hook fails.
			if opaqueTLS {
				if !b.allow(key) {
					return nil, ErrHandshakeLimit
				}
			} else if direct && b.exhausted(key) {
				return nil, ErrHandshakeLimit
			}
			var conn net.Conn
			var err error
			switch {
			case dial != nil:
				conn, err = dial(ctx, network, addr)
			case legacy != nil:
				conn, err = legacy(network, addr)
			default:
				conn, err = new(net.Dialer).DialContext(ctx, network, addr)
			}
			if err != nil || conn == nil {
				return conn, err
			}
			if err := path.Err(); err != nil {
				conn.Close()
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				conn.Close()
				return nil, err
			}
			if !opaqueTLS {
				// Charge only established sockets, before net/http starts TLS.
				// DNS and no-route failures consume no handshake budget.
				if peer, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
					key.peer = peer.AddrPort().Addr().Unmap().WithZone("").String()
				}
				if !b.allow(key) {
					conn.Close()
					return nil, ErrHandshakeLimit
				}
			}
			tunePathTCP(conn, b.stall)
			return conn, nil
		}
	}
	tr.DialContext = wrap(tr.DialContext, tr.Dial, false)
	if tr.DialTLSContext != nil || tr.DialTLS != nil {
		tr.DialTLSContext = wrap(tr.DialTLSContext, tr.DialTLS, true)
	}
}
