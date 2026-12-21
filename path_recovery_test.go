package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Both faults start at the same application offset, with identical data and
// detector settings. Only A's encrypted transport knows when it may forward
// again. Use -count for independent trials with fresh clients and listeners.
//
// MIST_F3_PAIR=1 go test -count=5 -timeout=4m -v -run '^TestF3TransferPair$' .
// MIST_F3_PAIR_RTT_MS sets both paths. MIST_F3_PAIR_B_RTT_MS optionally
// models a slower standby. MIST_F3_PAIR_PAUSE_MS affects pause cases only.
func TestF3TransferPair(t *testing.T) {
	if os.Getenv("MIST_F3_PAIR") != "1" {
		t.Skip("set MIST_F3_PAIR=1 for matched 700 ms pause and permanent silence")
	}
	for _, direction := range []string{"download", "upload"} {
		for _, fault := range []string{"pause", "silence"} {
			t.Run(direction+"/"+fault, func(t *testing.T) { checkF3TransferPair(t, direction, fault, 256<<10) })
		}
	}
}

// A local transport error needs no timeout. Keep this control separate
// from the pair where A is initially indistinguishable from a slow path.
func TestF3TransferClosed(t *testing.T) {
	if os.Getenv("MIST_F3_PAIR") != "1" {
		t.Skip("set MIST_F3_PAIR=1 for explicit transport closure")
	}
	for _, direction := range []string{"download", "upload"} {
		t.Run(direction, func(t *testing.T) { checkF3TransferPair(t, direction, "closed", 256<<10) })
	}
}

func TestF3PauseOffsets(t *testing.T) {
	if os.Getenv("MIST_F3_PAIR") != "1" {
		t.Skip("set MIST_F3_PAIR=1 for other pause offsets")
	}
	for _, direction := range []string{"download", "upload"} {
		for _, prefix := range []int{64 << 10, 512<<10 + 137, 1536 << 10} {
			t.Run(direction+"/"+strconv.Itoa(prefix), func(t *testing.T) {
				checkF3TransferPair(t, direction, "pause", prefix)
			})
		}
	}
}

func f3PairMillis(t *testing.T, name string, fallback, low, high int) int {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms < low || ms > high {
		t.Fatalf("%s must be between %d and %d", name, low, high)
	}
	return ms
}

func checkF3TransferPair(t *testing.T, direction, fault string, prefix int) {
	rtt := f3PairMillis(t, "MIST_F3_PAIR_RTT_MS", 100, 1, 1000)
	brtt := f3PairMillis(t, "MIST_F3_PAIR_B_RTT_MS", rtt, rtt, 1000)
	pause := 0
	if fault == "pause" {
		pause = f3PairMillis(t, "MIST_F3_PAIR_PAUSE_MS", 700, 1, 700)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var opens, helloA, helloB atomic.Int32
	origin := make(chan net.Conn, 1)
	exit := session.NewServer(session.ServerConfig{Dial: func(_ context.Context, _ string, network, target string) (net.Conn, error) {
		if network != "tcp" || target != "origin.test:443" || opens.Add(1) != 1 {
			return nil, session.ErrRefused
		}
		in, out := net.Pipe()
		origin <- out
		return in, nil
	}})
	defer exit.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == "fixture" }, exit.Serve)
	a := pathServer(t, handler, &helloA)
	b := pathServer(t, handler, &helloB)
	addrA, addrB := a.Listener.Addr().String(), b.Listener.Addr().String()
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	radio := f3Radio{delay: time.Duration(rtt) * time.Millisecond / 2}
	backup := f3Radio{delay: time.Duration(brtt) * time.Millisecond / 2}
	primary := make(chan net.Conn, 1)
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(dial context.Context, network, target string) (net.Conn, error) {
			var r *f3Radio // Only A can stall.
			switch target {
			case addrA:
				r = &radio
			case addrB:
				r = &backup
			default:
				return nil, session.ErrRefused
			}
			conn, err := new(net.Dialer).DialContext(dial, network, target)
			if err != nil {
				return nil, err
			}
			wire := r.attach(ctx, conn)
			if r == &radio && fault == "closed" {
				select {
				case primary <- wire:
				default:
				}
			}
			return wire, nil
		},
	}}
	defer hc.CloseIdleConnections()
	switched := make(chan time.Time, 1)
	opts := session.Options{OnEvent: func(e session.PathSwitch) {
		if e.From == addrA && e.To == addrB && e.Epoch == 2 {
			select {
			case switched <- time.Now():
			default:
			}
		}
	}}
	c, err := NewDeviceClientWithOptions(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, pipe.Device{ID: "fixture", PrivateKey: priv}, hc, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stream, err := c.DialContext(ctx, "tcp", "origin.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	service := <-origin
	defer service.Close()
	stream.SetDeadline(deadline)
	service.SetDeadline(deadline)
	src, dst := service, stream
	if direction == "upload" {
		src, dst = dst, src
	}
	fresh := prefix + (16 << 10)
	payload := streamPayload(1, 1, 2<<20)
	got := make([]byte, len(payload))
	// Bound sender lookahead. Until release, bytes at or beyond fresh cannot
	// have reached any send buffer. Do not time a read from the old backlog.
	release := make(chan struct{})
	sent := make(chan error, 1)
	go func() {
		if _, err := src.Write(payload[:fresh]); err != nil {
			sent <- err
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-release:
		}
		_, err := src.Write(payload[fresh:])
		sent <- err
	}()
	read := func(p []byte) {
		t.Helper()
		if _, err := io.ReadFull(dst, p); err != nil {
			t.Fatalf("read: %v, stats=%+v", err, c.Stats())
		}
	}
	read(got[:prefix])
	if st := c.Stats(); !st.Connected || st.Path != addrA || st.Epoch != 1 || st.Streams != 1 {
		t.Fatalf("before fault: %+v", st)
	}
	cut := time.Now()
	switch fault {
	case "closed":
		if err := (<-primary).Close(); err != nil {
			t.Fatal(err)
		}
	case "pause":
		until := cut.Add(time.Duration(pause) * time.Millisecond)
		radio.until.Store(&until)
	case "silence":
		radio.until.Store(&deadline)
	default:
		t.Fatal(fault)
	}
	close(release)
	read(got[prefix : fresh+1])
	firstAt := time.Now()
	firstEpoch := c.Stats().Epoch
	read(got[fresh+1:])
	completeAt := time.Now()
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	// Issue a separate message after receiving the entire file. On a
	// permanent cut it must be written and received after attaching to B.
	marker := streamPayload(1, 2, 32)
	proof := make([]byte, len(marker))
	proofEpoch := c.Stats().Epoch
	go func() { _, err := src.Write(marker); sent <- err }()
	read(proof)
	proofAt := time.Now()
	if err := <-sent; err != nil || !bytes.Equal(proof, marker) {
		t.Fatalf("post-transfer proof: %v", err)
	}
	st := c.Stats()
	var attached time.Time
	if st.Epoch != 1 {
		select {
		case attached = <-switched:
		case <-time.After(time.Second):
			t.Fatal("missing A to B event")
		}
	}
	ms := func(at time.Time) float64 {
		if at.IsZero() {
			return 0
		}
		return float64(at.Sub(cut)) / float64(time.Millisecond)
	}
	// LastRTT is sampled on attachment, from the session write through
	// verified WELCOME. ClientHello counts include the initial path race.
	cause := st.LastSwitch.Cause
	if cause == "" {
		cause = "none"
	}
	t.Logf("direction=%s fault=%s RTT_ms=%d bytes=%d cut_offset=%d fresh_offset=%d held=%d epoch=%d origins=%d switch_ms=%.2f first_fresh_ms=%.2f fresh_epoch=%d complete_ms=%.2f proof_ms=%.2f proof_epoch=%d "+
		"brtt_ms=%d pause_ms=%d hello_B=%d cause=%s recovery_ms=%.2f welcome_ms=%.2f suspect=%d averted=%d",
		direction, fault, rtt, len(payload), prefix, fresh, radio.held.Load(), st.Epoch, opens.Load(), ms(attached), ms(firstAt), firstEpoch, ms(completeAt), ms(proofAt), proofEpoch,
		brtt, pause, helloB.Load(), cause, float64(st.LastSwitch.Recovery)/1e6, float64(c.PathHistory()[1].LastRTT)/1e6, st.Suspicions, st.AvertedSwitches)
	if (fault != "closed" && radio.held.Load() == 0) || opens.Load() != 1 || !st.ProtectedResume || !st.DeviceAuthenticated || exit.ResumeReuses() != 0 || st.Streams != 1 || !st.Connected {
		t.Fatalf("transport or origin: %+v", st)
	}
	if fault == "pause" {
		if st.Epoch != 1 || st.Path != addrA || st.Resumes != 0 {
			t.Fatalf("false switch: %+v", st)
		}
	} else if st.Epoch != 2 || st.Path != addrB || st.Resumes != 1 || firstEpoch != 2 || proofEpoch != 2 || !attached.After(cut) {
		t.Fatalf("failed handoff: %+v", st)
	}
}
