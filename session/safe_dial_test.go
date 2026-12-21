package session

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/mistgate/mist/frame"
)

func TestSafeDialer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	local, hits := echo(t)
	d := SafeDialer{Resolver: &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected DNS lookup")
		return nil, ErrRefused
	}}}
	for _, addr := range []string{"0177.0.0.1:22", "0x7f.1:22", "0X7F000001:22", "2130706433:22", "10.0.0.01:80", "host.123:80", "host.0xA:80"} {
		if _, err := frame.Target("tcp", addr); !errors.Is(err, frame.ErrNumericHost) {
			t.Errorf("accepted numeric form %s", addr)
		}
		for _, nw := range []string{"tcp", "udp"} {
			if _, err := d.Dial(ctx, "owner", nw, addr); !errors.Is(err, ErrRefused) {
				t.Errorf("%s %s: %v", nw, addr, err)
			}
		}
	}
	for _, addr := range []string{"example.com:443", "foo-123.dev:80", "cafe:443", "0xabc.example:443", "9.9.9.9:53"} {
		if _, err := frame.Target("tcp", addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, nw := range []string{"tcp", "udp"} {
		for _, addr := range []string{local, "[::ffff:127.0.0.1]:22", "[::1]:80"} {
			if c, err := d.Dial(ctx, "owner", nw, addr); !errors.Is(err, ErrRefused) {
				if c != nil {
					c.Close()
				}
				t.Fatalf("%s %s: %v", nw, addr, err)
			}
		}
	}
	if hits.Load() != 0 {
		t.Fatal("origin reached")
	}
}

func TestSafeDialerChecksEachConcreteAddress(t *testing.T) {
	for _, s := range []string{"0.0.0.1", "127.0.0.1", "100.64.1.1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "192.0.0.1", "198.18.1.1", "169.254.169.254", "168.63.129.16", "203.0.113.1", "239.1.2.3", "240.0.0.1", "255.255.255.255", "::ffff:10.1.2.3", "fe80::a%zone", "fc00::1", "ff02::1", "2001:db8::1", "64:ff9b::7f00:1", "2002:7f00:1::", "3fff::1"} {
		if PublicDestination(netip.MustParseAddr(s)) {
			t.Errorf("public %s", s)
		}
	}
	public := netip.MustParseAddr("9.9.9.9")
	if !PublicDestination(public) || !PublicDestination(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Fatal("public address denied")
	}
	d := SafeDialer{Deny: func(ip netip.Addr) bool { return ip == public }}
	if !errors.Is(d.control(t.Context(), "tcp6", "[::ffff:9.9.9.9]:443", nil), ErrRefused) {
		t.Fatal("mapped policy")
	}
	// Simulate consecutive resolver answers passed by net.Dialer to ControlContext.
	// The check receives only the final IP, never the original, mutable name.
	d = SafeDialer{}
	if err := d.control(t.Context(), "tcp4", "9.9.9.9:443", nil); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(d.control(t.Context(), "tcp4", "127.0.0.1:443", nil), ErrRefused) {
		t.Fatal("address change ignored")
	}
}

func TestOldNumericOpenRefusesOnlyStream(t *testing.T) {
	s := newState(t.Context())
	s.exit = NewServer(ServerConfig{Dial: dial})
	defer s.exit.Close()
	defer s.cancel()
	l := newLink(nil, 1)
	if !s.attach(l, true) {
		t.Fatal("attach")
	}
	if err := s.apply(l, frame.Record{Kind: frame.Open, Epoch: 1, ID: 1, Body: append([]byte{1}, "0x7f.1:80"...)}); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.next(l); !ok || r.Kind != frame.Reset || r.Pos != frame.Refused || len(s.streams) != 0 {
		t.Fatal("unexpected refusal")
	}
	if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: 2}); err != nil {
		t.Fatal(err)
	}
	if r, ok := s.next(l); !ok || r.Kind != frame.Pong || r.Pos != 2 {
		t.Fatal("peer lost")
	}
}
