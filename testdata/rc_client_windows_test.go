//go:build windows && mistv1

// Compiled only as a test overlay in the Windows client's internal/engine.
// All real listeners and dials are restricted to loopback. The TUN device
// is an in-memory packet queue, never a Windows adapter.
package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
	"github.com/mistgate/mistgate-client/core/internal/profile"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const rcDNS4 = "192.0.2.53:53"
const rcDNS6 = "[2001:db8::53]:53"

type rcProfile struct {
	Raw                         json.RawMessage
	Seed, Root                  []byte
	Echo                        netip.AddrPort
	NoIPv6, LegacyBinary, Crash bool
}

const rcCrashStatus = 73

// Keep the same exit and both HTTP/2 endpoints alive over client restarts.
// Send only synthetic test material to the worker, over a private pipe.
func TestMistRCNetwork(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	id := hex.EncodeToString(sum[:])
	legacy := strings.Repeat("cd", 32)
	echo, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	dns, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	var signed, overlapping atomic.Bool
	var queries, tcpOpens, udpOpens, cuts, probeFails atomic.Int32
	var exit *session.Server
	exit = session.NewServer(session.ServerConfig{ResumeTTL: 2 * time.Second, Dial: func(ctx context.Context, owner, network, target string) (net.Conn, error) {
		if (signed.Load() && owner != id) || (!signed.Load() && owner != "old-client") {
			t.Error("unexpected principal")
			return nil, errors.New("invalid test identity")
		}
		if exit.Counts()[owner] == 2 {
			overlapping.Store(true)
		}
		switch network + " " + target {
		case "tcp " + echo.Addr().String():
			tcpOpens.Add(1)
			return new(net.Dialer).DialContext(ctx, "tcp6", echo.Addr().String())
		case "udp " + rcDNS4, "udp " + rcDNS6:
			udpOpens.Add(1)
			return new(net.Dialer).DialContext(ctx, "udp6", dns.LocalAddr().String())
		case "tcp [::1]:1":
			probeFails.Add(1)
			return nil, errors.New("simulated IPv6 probe failure")
		default:
			t.Error("unexpected origin")
			return nil, errors.New("destination outside the test")
		}
	}})
	ingress := func(v6 bool) *httptest.Server {
		h := pipe.HandlerWithDevices(func(token string) (string, bool) {
			return "old-client", !signed.Load() && token == legacy
		}, func(device string) (ed25519.PublicKey, bool) {
			return pub, signed.Load() && device == id
		}, exit.Serve)
		mux := http.NewServeMux()
		mux.Handle("/mist/v1", h)
		s := httptest.NewUnstartedServer(mux)
		if v6 {
			s.Listener.Close()
			s.Listener, err = net.Listen("tcp6", "[::1]:0")
			if err != nil {
				t.Fatal(err)
			}
		}
		s.EnableHTTP2 = true
		s.StartTLS()
		t.Cleanup(s.Close)
		return s
	}
	a, b := ingress(false), ingress(true)
	defer exit.Close()
	go rcServeDNS(dns, &queries)
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				var v [1]byte
				for {
					if _, err := io.ReadFull(conn, v[:]); err != nil {
						return
					}
					if v[0] == 2 {
						cuts.Add(1)
						a.CloseClientConnections() // drop A before delivering byte 2
					}
					if _, err := conn.Write(v[:]); err != nil {
						return
					}
				}
			}()
		}
	}()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := rcProfile{Root: a.Certificate().Raw, Echo: netip.MustParseAddrPort(echo.Addr().String())}
	settings := map[string]any{"urls": []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, "server_name": "example.com", "credential": legacy}
	stages := []string{"legacy-profile", "signed", "signed-crash", "signed-restart", "no-ipv6-at-exit"}
	old := os.Getenv("MIST_RC_LEGACY_BINARY")
	if old != "" {
		stages = append([]string{"previous-client"}, stages...)
	}
	for _, stage := range stages {
		if stage == "signed" {
			signed.Store(true)
			delete(settings, "credential")
			settings["auth"], settings["key_id"] = "ed25519-v1", id
			cfg.Seed = key.Seed()
		}
		cfg.NoIPv6 = stage == "no-ipv6-at-exit"
		cfg.Crash = stage == "signed-crash"
		cfg.LegacyBinary = stage == "previous-client"
		worker := exe
		if cfg.LegacyBinary {
			worker = old
		}
		cfg.Raw, err = json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		input, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		tcpOpens.Store(0)
		overlapping.Store(false)
		udpOpens.Store(0)
		queries.Store(0)
		cuts.Store(0)
		ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
		cmd := exec.CommandContext(ctx, worker, "-test.run=^TestMistRCWorker$", "-test.timeout=15s", "-test.v")
		cmd.Env = append(os.Environ(), "MIST_RC_WORKER=1")
		cmd.Stdin = bytes.NewReader(input)
		output, err := cmd.CombinedOutput()
		cancel()
		if cfg.Crash {
			// A hard exit deliberately bypasses all client cleanup. Observe
			// the retained session, then restart without waiting for expiry.
			var e *exec.ExitError
			if !errors.As(err, &e) || e.ExitCode() != rcCrashStatus || exit.Counts()[id] != 1 {
				t.Fatalf("expected a crashed worker with one retained session, got %v\n%s", err, output)
			}
		} else if err != nil || !bytes.Contains(output, []byte("--- PASS: TestMistRCWorker (")) {
			t.Fatalf("%s: %v\n%s", stage, err, output)
		}
		deadline := time.Now().Add(time.Second)
		if stage == "signed-restart" {
			deadline = time.Now().Add(4 * time.Second)
		}
		for !cfg.Crash && len(exit.Counts()) != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !cfg.Crash && len(exit.Counts()) != 0 {
			t.Fatalf("%s left live sessions at exit", stage)
		}
		if overlapping.Load() != (stage == "signed-restart") {
			t.Fatalf("%s: unexpected overlap of device sessions", stage)
		}
		tcp, udp, q, cut := tcpOpens.Load(), udpOpens.Load(), queries.Load(), cuts.Load()
		counts := exit.Counts()
		t.Logf("%s: TCP opens=%d UDP opens=%d DNS queries=%d A cuts=%d overlap=%t retained sessions=%d", stage, tcp, udp, q, cut, overlapping.Load(), counts[id]+counts["old-client"])
		if cfg.NoIPv6 {
			if tcp != 0 || udp != 1 || q != 1 || cut != 0 || probeFails.Load() != 1 {
				t.Fatal("failed-probe DNS policy was bypassed")
			}
		} else if tcp != 2 || udp != 2 || q != 4 || cut != 1 {
			t.Fatalf("%s: unexpected origin counts or missing path change", stage)
		}
	}
}

// Serve both records from a UDP6 socket, independent of the family of the
// inner packet. No forwarding and no calls to the system resolver.
func rcServeDNS(c net.PacketConn, count *atomic.Int32) {
	var p [1500]byte
	for {
		n, addr, err := c.ReadFrom(p[:])
		if err != nil {
			return
		}
		var msg dnsmessage.Message
		if msg.Unpack(p[:n]) != nil || len(msg.Questions) != 1 || msg.Header.Response {
			continue
		}
		q := msg.Questions[0]
		if q.Name.String() != "mist.invalid." || q.Class != dnsmessage.ClassINET {
			continue
		}
		count.Add(1)
		msg.Response = true
		ans := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 10}}
		switch q.Type {
		case dnsmessage.TypeAAAA:
			ans.Body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::42").As16()}
		case dnsmessage.TypeA:
			ans.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 42}}
		default:
			continue
		}
		msg.Answers = []dnsmessage.Resource{ans}
		if reply, err := msg.Pack(); err == nil {
			_, _ = c.WriteTo(reply, addr)
		}
	}
}

// The client already supplies the packetTun fixture. Capture the reverse
// direction as well, so a DNS response must travel all the way through gVisor.
type rcTun struct {
	*packetTun
	replies chan []byte
}

func (d *rcTun) Write(bufs [][]byte, off int) (int, error) {
	for i, b := range bufs {
		select {
		case d.replies <- bytes.Clone(b[off:]):
		case <-d.done:
			return i, os.ErrClosed
		}
	}
	return len(bufs), nil
}

func rcUDP6(src, dst netip.AddrPort, body []byte) []byte {
	n := uint16(header.UDPMinimumSize + len(body))
	packet := make([]byte, header.IPv6MinimumSize+int(n))
	from, to := tcpip.AddrFrom16(src.Addr().As16()), tcpip.AddrFrom16(dst.Addr().As16())
	ip := header.IPv6(packet)
	ip.Encode(&header.IPv6Fields{PayloadLength: n, TransportProtocol: header.UDPProtocolNumber, HopLimit: 64, SrcAddr: from, DstAddr: to})
	u := header.UDP(packet[header.IPv6MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: n})
	copy(u.Payload(), body)
	sum := ^u.CalculateChecksum(checksum.Checksum(body, header.PseudoHeaderChecksum(header.UDPProtocolNumber, from, to, n)))
	if sum == 0 {
		sum = 0xffff
	}
	u.SetChecksum(sum)
	return packet
}

func (d *rcTun) ask(t *testing.T, id uint16, v6, aaaa, empty bool) {
	t.Helper()
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("mist.invalid."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}
	if aaaa {
		q.Type = dnsmessage.TypeAAAA
	}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	src, dst := netip.MustParseAddrPort("192.0.2.10:30000"), netip.MustParseAddrPort(rcDNS4)
	if v6 {
		src, dst = netip.MustParseAddrPort("[2001:db8::10]:30000"), netip.MustParseAddrPort(rcDNS6)
		d.in <- rcUDP6(src, dst, raw)
	} else {
		d.in <- udpPacket(src, dst, raw)
	}
	var packet []byte
	select {
	case packet = <-d.replies:
	case <-time.After(3 * time.Second):
		t.Fatalf("DNS question %d timed out", id)
	}
	var ip header.Network
	if v6 {
		ip = header.IPv6(packet)
	} else {
		ip = header.IPv4(packet)
	}
	source, destination := ip.SourceAddress(), ip.DestinationAddress()
	from, _ := netip.AddrFromSlice(source.AsSlice())
	to, _ := netip.AddrFromSlice(destination.AsSlice())
	if from != dst.Addr() || to != src.Addr() {
		t.Fatal("wrong DNS response address")
	}
	u := header.UDP(ip.Payload())
	if u.SourcePort() != dst.Port() || u.DestinationPort() != src.Port() {
		t.Fatal("wrong UDP return ports")
	}
	if v6 && !u.IsChecksumValid(ip.SourceAddress(), ip.DestinationAddress(), checksum.Checksum(u.Payload(), 0)) {
		t.Fatal("invalid UDP6 checksum")
	}
	var got dnsmessage.Message
	if err := got.Unpack(u.Payload()); err != nil {
		t.Fatal(err)
	}
	if got.ID != id || !got.Response || got.RCode != dnsmessage.RCodeSuccess || len(got.Questions) != 1 || got.Questions[0] != q {
		t.Fatalf("invalid DNS response to query %d", id)
	}
	if empty {
		if len(got.Answers) != 0 {
			t.Fatal("unexpected AAAA on IPv4-only exit")
		}
		return
	}
	if len(got.Answers) != 1 || got.Answers[0].Header.Name != q.Name || got.Answers[0].Header.Type != q.Type {
		t.Fatalf("missing answer for %v", q)
	}
	if aaaa {
		if got.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA != netip.MustParseAddr("2001:db8::42").As16() {
			t.Fatal("wrong AAAA address")
		}
	} else if got.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 42} {
		t.Fatal("wrong A address")
	}
}

type rcDenyDirect struct{ t *testing.T }

func (d rcDenyDirect) DialTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	d.t.Error("unexpected direct TCP dial")
	return nil, errors.New("direct path disabled")
}

func (d rcDenyDirect) ListenUDP(context.Context) (packetFlow, error) {
	d.t.Error("unexpected direct UDP flow")
	return nil, errors.New("direct path disabled")
}

func TestMistRCWorker(t *testing.T) {
	if os.Getenv("MIST_RC_WORKER") != "1" {
		t.Skip("run via TestMistRCNetwork")
	}
	var cfg rcProfile
	if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	p, err := profile.ParseMistPath(cfg.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Seed) > 0 {
		binder, ok := any(p).(interface{ BindDevice([]byte) error })
		if !ok || binder.BindDevice(cfg.Seed) != nil {
			t.Fatal("device bind failed")
		}
	}
	paths, err := resolveMist(ctx, p, netip.ParseAddr)
	if err != nil || len(paths.urls) != 2 {
		t.Fatalf("expected two numeric endpoints: %v", err)
	}
	tr := paths.transport(p.ServerName, func(ctx context.Context, ep netip.AddrPort) (net.Conn, error) {
		if !ep.Addr().IsLoopback() {
			return nil, errors.New("non-loopback endpoint")
		}
		return new(net.Dialer).DialContext(ctx, "tcp", ep.String())
	})
	cert, err := x509.ParseCertificate(cfg.Root)
	if err != nil {
		t.Fatal(err)
	}
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	tr.TLSClientConfig.RootCAs.AddCert(cert)
	// Both client source revisions use the same local Mist transport.
	// Accept only the expected API at each side of the upgrade.
	var out *mistOutbound
	switch start := any(startMist).(type) {
	case func(context.Context, mistPaths, string, *http.Transport) (*mistOutbound, error):
		if !cfg.LegacyBinary {
			t.Fatal("expected current Windows client")
		}
		out, err = start(ctx, paths, p.Credential, tr)
	case func(context.Context, mistPaths, *profile.Mist, *http.Transport) (*mistOutbound, error):
		if cfg.LegacyBinary {
			t.Fatal("expected pre-device-auth Windows client")
		}
		out, err = start(ctx, paths, p, tr)
	default:
		t.Fatal("unknown Windows client start API")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	// Process-local replacement before starting any bridge goroutine.
	vpn6Probes = []netip.AddrPort{cfg.Echo}
	if cfg.NoIPv6 {
		vpn6Probes = []netip.AddrPort{netip.MustParseAddrPort("[::1]:1")}
	}
	dev := &rcTun{newPacketTun(), make(chan []byte, 8)}
	bridge, err := newGvisorBridge(ctx, dev, 1500, out, rcDenyDirect{t}, nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()
	if cfg.NoIPv6 {
		deadline := time.Now().Add(2 * time.Second)
		for !bridge.noVPN6.Load() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !bridge.deadEnd6(netip.MustParseAddrPort("[2001:db8::42]:443"), appNone) {
			t.Fatal("failed probe not reflected in TCP policy")
		}
		dev.ask(t, 5, false, true, true)
		dev.ask(t, 6, false, false, false)
		return
	}
	conn, err := bridge.dialTCP(ctx, cfg.Echo)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := byte(1); i <= 3; i++ {
		if _, err := conn.Write([]byte{i}); err != nil {
			t.Fatal(err)
		}
		var v [1]byte
		if _, err := io.ReadFull(conn, v[:]); err != nil || v[0] != i {
			t.Fatalf("echo step %d: %v payload %v", i, err, v)
		}
		if i == 3 {
			break
		}
		endpoint, err := url.Parse(paths.urls[i-1])
		if err != nil {
			t.Fatal(err)
		}
		stats := out.client.Stats()
		if stats.Epoch != uint64(i) || stats.Path != endpoint.Host {
			t.Fatalf("step %d: epoch=%d path=%s", i, stats.Epoch, stats.Path)
		}
		dev.ask(t, uint16(i*2-1), false, false, false)
		dev.ask(t, uint16(i*2), true, true, false)
	}
	if cfg.Crash && !t.Failed() {
		os.Exit(rcCrashStatus)
	}
}
