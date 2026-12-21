package session

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/mistgate/mist/frame"
)

// PublicDestination is the baseline IP policy for an internet-only exit.
// In addition to private and non-unicast addresses, exclude special-use and
// translation ranges. Administrators must still deny their own routed networks.
func PublicDestination(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() && !globalV6.Contains(ip) {
		return false
	}
	for _, prefix := range specialUse {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

var globalV6 = netip.MustParsePrefix("2000::/3")
var specialUse = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), // Azure host agent, reachable from every Azure VM
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

// SafeDialer is a direct, internet-only ServerConfig.Dial implementation.
// The zero value uses the system resolver. Deny adds deployment-specific
// restrictions (e.g. the panel and public management addresses). It receives
// an unmapped IP and may be called concurrently. Keep it fast and local.
type SafeDialer struct {
	Resolver *net.Resolver
	Deny     func(netip.Addr) bool
}

func (d SafeDialer) Dial(ctx context.Context, _ string, network, address string) (net.Conn, error) {
	if _, err := frame.Target(network, address); err != nil {
		return nil, ErrRefused
	}
	// Go runs ControlContext for each concrete destination immediately before
	// connect. No preliminary name check followed by a second DNS lookup.
	dialer := net.Dialer{Timeout: 10 * time.Second, Resolver: d.Resolver, ControlContext: d.control}
	return dialer.DialContext(ctx, network, address)
}

func (d SafeDialer) control(ctx context.Context, _, address string, _ syscall.RawConn) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dest, err := netip.ParseAddrPort(address)
	if err != nil || dest.Port() == 0 || !PublicDestination(dest.Addr()) {
		return ErrRefused
	}
	ip := dest.Addr().Unmap()
	if d.Deny != nil && d.Deny(ip) {
		return ErrRefused
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ErrRefused
	}
	for _, addr := range addrs {
		// InterfaceAddrs returns local *net.IPNet values. Fail closed if
		// the platform cannot supply a usable interface address.
		n, ok := addr.(*net.IPNet)
		if !ok {
			return ErrRefused
		}
		local, ok := netip.AddrFromSlice(n.IP)
		if !ok || local.Unmap() == ip {
			return ErrRefused
		}
	}
	return nil
}
