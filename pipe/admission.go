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
	MaxPending int // concurrent unauthenticated streams (64)
	PerIP      int // attempts per second per socket peer (20)
	Burst      int // immediate attempts per peer (64)
	MaxIPs     int // maximum tracked peers (4096)
}

// Admission must be shared between requests. A nil *Admission preserves
// the original unrestricted handler behavior for existing integrations.
type Admission struct {
	pending chan struct{}
	peers   *limit.Table[netip.Addr]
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
	return &Admission{pending: make(chan struct{}, c.MaxPending), peers: limit.New[netip.Addr](c.PerIP, c.Burst, c.MaxIPs)}
}

func (a *Admission) acquire(r *http.Request) (func(), bool) {
	// Peer attribution comes from the socket. Forwarding headers are untrusted.
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return nil, false
	}
	select {
	case a.pending <- struct{}{}:
	default:
		return nil, false
	}
	if !a.peers.Allow(remote.Addr().WithZone("").Unmap()) {
		<-a.pending
		return nil, false
	}
	return sync.OnceFunc(func() { <-a.pending }), true
}
