package pipe

import (
	"net/http"
	"net/netip"
	"sync"

	"github.com/mistgate/mist/internal/limit"
)

// AdmissionConfig limits Mist authentication after TLS at an HTTP/2 endpoint.
// Nonpositive values select the defaults. Size for shared client NATs.
type AdmissionConfig struct {
	MaxPending  int // concurrent unauthenticated streams (64)
	PeerPending int // concurrent unauthenticated streams per socket peer (MaxPending/8, at least 1)
	PerIP       int // attempts per second per socket peer (20)
	Burst       int // immediate attempts per peer (64)
	MaxIPs      int // maximum tracked peers (4096)
}

// A socket peer is an IPv4 address or an IPv6 /64, the smallest block a
// single subscriber usually controls.
//
// Admission must be shared between requests. A nil *Admission preserves
// the original unrestricted handler behavior for existing integrations.
type Admission struct {
	pending  chan struct{}
	peers    *limit.Table[netip.Addr]
	mu       sync.Mutex
	inflight map[netip.Addr]int
	perPeer  int
}

func NewAdmission(c AdmissionConfig) *Admission {
	if c.MaxPending <= 0 {
		c.MaxPending = 64
	}
	if c.PerIP <= 0 {
		c.PerIP = 20
	}
	if c.Burst <= 0 {
		c.Burst = 64
	}
	if c.MaxIPs <= 0 {
		c.MaxIPs = 4096
	}
	if c.PeerPending <= 0 {
		c.PeerPending = max(1, c.MaxPending/8)
	}
	return &Admission{
		pending:  make(chan struct{}, c.MaxPending),
		peers:    limit.New[netip.Addr](c.PerIP, c.Burst, c.MaxIPs),
		inflight: make(map[netip.Addr]int),
		perPeer:  c.PeerPending,
	}
}

func peerKey(addr netip.Addr) netip.Addr {
	addr = addr.WithZone("").Unmap()
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.Addr()
	}
	return addr
}

func (a *Admission) acquire(r *http.Request) (func(), bool) {
	// Peer attribution comes from the socket. Forwarding headers are untrusted.
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil, false
	}
	peer := peerKey(remote.Addr())
	// One peer must not hold every slot for the whole authentication budget.
	a.mu.Lock()
	if a.inflight[peer] >= a.perPeer {
		a.mu.Unlock()
		return nil, false
	}
	a.inflight[peer]++
	a.mu.Unlock()
	leave := func() {
		a.mu.Lock()
		if a.inflight[peer]--; a.inflight[peer] == 0 {
			delete(a.inflight, peer)
		}
		a.mu.Unlock()
	}
	select {
	case a.pending <- struct{}{}:
	default:
		leave()
		return nil, false
	}
	if !a.peers.Allow(peer) {
		<-a.pending
		leave()
		return nil, false
	}
	return sync.OnceFunc(func() { <-a.pending; leave() }), true
}
