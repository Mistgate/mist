package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// httptest servers share the same built-in certificate. Issue a different
// leaf for each path so trusting B cannot accidentally authenticate A.
func pathServer(t *testing.T, handler http.Handler, attempts *atomic.Int32) *httptest.Server {
	t.Helper()
	return pathServerUntil(t, handler, attempts, time.Now().Add(time.Hour))
}

func pathServerUntil(t *testing.T, handler http.Handler, attempts *atomic.Int32, notAfter time.Time) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(handler)
	t.Cleanup(s.Close)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		IPAddresses:  []net.IP{s.Listener.Addr().(*net.TCPAddr).IP},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // expected client TLS alerts
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			attempts.Add(1)
			return nil, nil
		},
	}
	s.StartTLS()
	return s
}

// Advance only the test TLS verifier's clock. Transport, session timers,
// application deadlines and the computer's wall clock remain unchanged.
func TestCertificateExpiryDuringResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	now := time.Now()
	var offset atomic.Int64
	var dials, helloA, helloB, authorized atomic.Int32
	exit := session.NewServer(session.ServerConfig{Dial: func(_ context.Context, id, network, target string) (net.Conn, error) {
		if id != "clock-test" || network != "tcp" || target != "echo.test:443" || dials.Add(1) != 1 {
			return nil, session.ErrRefused
		}
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}})
	defer exit.Close()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	handler := pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { authorized.Add(1); return pub, id == "clock-test" }, exit.Serve)
	a := pathServerUntil(t, handler, &helloA, now.Add(time.Hour))
	b := pathServerUntil(t, handler, &helloB, now.Add(2*time.Hour))
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	hc := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS13, Time: func() time.Time { return now.Add(time.Duration(offset.Load())) },
	}}}
	defer hc.CloseIdleConnections()
	c, err := NewDeviceClientWithOptions(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, pipe.Device{ID: "clock-test", PrivateKey: priv}, hc, session.Options{FailbackDelay: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialContext(ctx, "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	echo := func(seq byte, server *httptest.Server) {
		t.Helper()
		if _, err := conn.Write([]byte{seq}); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != seq {
			t.Fatalf("echo %d: %v", seq, err)
		}
		if s := c.Stats(); s.Path != server.Listener.Addr().String() || !s.ProtectedResume || !s.DeviceAuthenticated || s.Epoch != uint64(seq) {
			t.Fatalf("echo %d stats: %+v", seq, s)
		}
	}
	echo(1, a)
	offset.Store(int64(61 * time.Minute))
	a.CloseClientConnections()
	echo(2, b)
	// The failed reconnect to expired A must not invalidate B's session.
	b.CloseClientConnections()
	echo(3, b)
	if helloA.Load() < 2 {
		t.Fatal("expired A was not tried")
	}
	authBefore := authorized.Load()
	oldA, oldB := helloA.Load(), helloB.Load()
	offset.Store(int64(121 * time.Minute))
	b.CloseClientConnections()
	select {
	case <-c.Done():
	case <-ctx.Done():
		t.Fatal("both paths expired but client kept retrying")
	}
	_, err = c.DialContext(ctx, "tcp", "echo.test:443")
	var expired x509.CertificateInvalidError
	if !errors.As(err, &expired) || expired.Reason != x509.Expired {
		t.Fatalf("missing expiry cause: %v", err)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.As(err, &expired) || expired.Reason != x509.Expired {
		t.Fatalf("existing stream after expiry: n=%d err=%v", n, err)
	}
	if authorized.Load() != authBefore || helloA.Load() <= oldA || helloB.Load() <= oldB || dials.Load() != 1 || c.Stats().Connected || exit.ResumeReuses() != 0 {
		t.Fatalf("invalid expiry outcome: TLS %d/%d, auth %d/%d, dials %d, stats=%+v", helloA.Load(), helloB.Load(), authorized.Load(), authBefore, dials.Load(), c.Stats())
	}
	t.Logf("expired_A_fallback=true both_expired=true cause=x509.Expired origin_dials=%d resumes=%d", dials.Load(), c.Stats().Resumes)
}

func TestH2PathFailures(t *testing.T) {
	for _, tc := range []struct {
		name                                                    string
		resume, rejectBothCerts, wrongService, rejectCredential bool
	}{
		{name: "bad-certificate"},
		{name: "resume-past-bad-certificate", resume: true},
		{name: "both-untrusted", rejectBothCerts: true},
		{name: "wrong-http-service", wrongService: true},
		{name: "credential-rejected", rejectCredential: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			var dials, helloA, helloB, requestsA, authB atomic.Int32
			defer func() {
				t.Logf("A TLS attempts=%d HTTP requests=%d, B TLS attempts=%d authorizations=%d, origin dials=%d", helloA.Load(), requestsA.Load(), helloB.Load(), authB.Load(), dials.Load())
			}()
			exit := session.NewServer(session.ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
				dials.Add(1)
				a, b := net.Pipe()
				go func() { defer b.Close(); io.Copy(b, b) }()
				return a, nil
			}})
			defer exit.Close()
			denied := pipe.Handler(func(string) (string, bool) { return "", false }, exit.Serve)
			a := pathServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requestsA.Add(1)
				if tc.wrongService {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
				denied.ServeHTTP(w, r)
			}), &helloA)
			b := pathServer(t, pipe.Handler(func(key string) (string, bool) {
				authB.Add(1)
				return "device", key == "fixture"
			}, exit.Serve), &helloB)
			roots := x509.NewCertPool()
			if !tc.rejectBothCerts {
				roots.AddCert(b.Certificate())
			}
			if tc.wrongService || tc.rejectCredential {
				roots.AddCert(a.Certificate())
			}
			hc := &http.Client{Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
			}}
			defer hc.CloseIdleConnections()
			urls := []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}
			if tc.resume {
				urls[0], urls[1] = urls[1], urls[0]
			}
			client, err := NewClient(ctx, urls, "fixture", hc)
			if client != nil {
				defer client.Close()
			}
			switch {
			case tc.rejectBothCerts:
				var invalid *tls.CertificateVerificationError
				if client != nil || !errors.As(err, &invalid) || helloA.Load() == 0 || helloB.Load() == 0 || requestsA.Load() != 0 || authB.Load() != 0 {
					t.Fatalf("untrusted paths: err=%v hellos=%d/%d requests=%d authB=%d", err, helloA.Load(), helloB.Load(), requestsA.Load(), authB.Load())
				}
				return
			case tc.rejectCredential:
				if client != nil || !errors.Is(err, pipe.ErrUnauthorized) || requestsA.Load() != 1 || helloB.Load() != 0 {
					t.Fatalf("credential rejection: err=%v requests=%d helloB=%d", err, requestsA.Load(), helloB.Load())
				}
				return
			}
			if err != nil {
				t.Fatalf("expected fallback to B: %v", err)
			}
			stream, err := client.DialContext(ctx, "tcp", "echo.test:443")
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			deadline, _ := ctx.Deadline()
			if err := stream.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			echo := func(payload string) {
				t.Helper()
				if _, err := io.WriteString(stream, payload); err != nil {
					t.Fatal(err)
				}
				reply := make([]byte, len(payload))
				if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != payload {
					t.Fatalf("echo failed: %v, stats=%+v", err, client.Stats())
				}
			}
			echo("first")
			wantAuth := int32(1)
			if tc.resume {
				// Initial B, then an invalid certificate on A during RESUME.
				// B must accept the same session and retain its origin socket.
				if helloA.Load() != 0 {
					t.Fatal("unexpected initial attempt on A")
				}
				b.CloseClientConnections()
				echo("second")
				wantAuth = 2
			}
			var wantRequests int32
			if tc.wrongService {
				wantRequests = 1
			}
			if helloA.Load() == 0 || requestsA.Load() != wantRequests {
				t.Errorf("unexpected attempts to A: TLS=%d HTTP=%d", helloA.Load(), requestsA.Load())
			}
			if client.Stats().Path != b.Listener.Addr().String() || authB.Load() != wantAuth || dials.Load() != 1 {
				t.Fatalf("stats=%+v authB=%d dials=%d", client.Stats(), authB.Load(), dials.Load())
			}
		})
	}
}

// TestH2NetworkHandoff uses real TCP, TLS and HTTP/2. Simulate route loss
// and change the source address on loopback without editing OS routes.
func TestH2NetworkHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	var dials, helloA, helloB, badTLS, badHTTP, noRoute atomic.Int32
	go func() {
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	exit := session.NewServer(session.ServerConfig{Dial: func(c context.Context, _, _, _ string) (net.Conn, error) {
		dials.Add(1)
		return new(net.Dialer).DialContext(c, "tcp", origin.Addr().String())
	}})
	defer exit.Close()
	serve := pipe.Handler(func(key string) (string, bool) { return "device", key == "fixture" }, exit.Serve)
	before, after := net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 2)
	// Some systems only expose 127.0.0.1. Still exercise the outage there.
	if probe, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: after}); err != nil {
		t.Logf("secondary loopback IP unavailable, keeping the same source IP: %v", err)
		after = before
	} else {
		probe.Close()
	}
	checkSource := func(want net.IP) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil || !net.ParseIP(host).Equal(want) {
				t.Errorf("unexpected client address %q, want %s", r.RemoteAddr, want)
			}
			serve.ServeHTTP(w, r)
		})
	}
	a := pathServer(t, checkSource(before), &helloA)
	b := pathServer(t, checkSource(after), &helloB)
	untrusted := pathServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { badHTTP.Add(1) }), &badTLS)
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())

	var outage atomic.Pointer[time.Time]
	tr := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			source := before
			if start := outage.Load(); start != nil {
				// Both routes disappear. A then presents an untrusted
				// certificate before a route to B becomes available.
				if time.Since(*start) < time.Second || addr == b.Listener.Addr().String() && badTLS.Load() == 0 {
					noRoute.Add(1)
					return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ENETUNREACH}
				}
				source = after
				if addr == a.Listener.Addr().String() {
					addr = untrusted.Listener.Addr().String()
				}
			}
			d := net.Dialer{LocalAddr: &net.TCPAddr{IP: source}}
			return d.DialContext(c, network, addr)
		},
	}
	defer tr.CloseIdleConnections()
	cl, err := NewClient(ctx, []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}, "fixture", &http.Client{Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	stream, err := cl.DialContext(ctx, "tcp", origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1<<20)
	rand.Read(payload)
	got := make([]byte, len(payload))
	chunk := len(payload) / 16
	for i := 0; i < len(payload); i += chunk {
		if i == len(payload)/2 {
			if cl.Stats().Path != a.Listener.Addr().String() {
				t.Fatal("primary was not A")
			}
			start := time.Now()
			outage.Store(&start)
			a.CloseClientConnections()
		}
		if _, err := stream.Write(payload[i : i+chunk]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(stream, got[i:i+chunk]); err != nil {
			t.Fatal(err)
		}
		if i == len(payload)/2 {
			t.Logf("first 64 KiB after route loss in %v", time.Since(*outage.Load()))
		}
	}
	stats := cl.Stats()
	t.Logf("source=%s -> %s, route failures=%d, rejected TLS=%d, untrusted requests=%d, origin dials=%d, epoch=%d",
		before, after, noRoute.Load(), badTLS.Load(), badHTTP.Load(), dials.Load(), stats.Epoch)
	if !bytes.Equal(payload, got) || stats.Path != b.Listener.Addr().String() || !stats.Connected ||
		helloA.Load() != 1 || helloB.Load() != 1 || noRoute.Load() == 0 || badTLS.Load() != 1 || badHTTP.Load() != 0 || dials.Load() != 1 {
		t.Fatalf("handoff failed, stats=%+v TLS A/B=%d/%d", stats, helloA.Load(), helloB.Load())
	}
}
