// Compiled by TestV1ReleaseInterop in an isolated module.
package compat

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	legacy "compat.test/legacy"
	oldpipe "compat.test/legacy/pipe"
	oldsession "compat.test/legacy/session"
	"github.com/mistgate/mist"
	"github.com/mistgate/mist/frame"
	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

const legacyLimit = 16

// Inspect the request after authentication without wrapping the channel
// itself (the TLS binding requires the original pipe). A server-side RESET
// can also produce ErrCapacity, but the client must reject locally.
type observedBody struct {
	io.ReadCloser
	opens         *atomic.Int32
	codec         frame.Codec
	authenticated bool
	raw           bytes.Buffer
}

func (b *observedBody) Read(p []byte) (int, error) {
	if !b.authenticated || len(p) == 0 {
		return b.ReadCloser.Read(p)
	}
	if b.raw.Len() == 0 {
		r, err := b.codec.Read(io.TeeReader(b.ReadCloser, &b.raw))
		if err != nil {
			return 0, err
		}
		b.codec.Settings = false // Only START or RESUME has a settings block.
		if r.Kind == frame.Open {
			b.opens.Add(1)
		}
	}
	return b.raw.Read(p)
}

// Keep the other TCP connections active across the same path failure.
func acceptEchoes(origin *net.TCPListener, count int, deadline time.Time) {
	for range count {
		c, err := origin.AcceptTCP()
		if err != nil {
			return // a missing echo fails the client's ReadFull
		}
		go func() {
			defer c.Close()
			c.SetDeadline(deadline)
			io.Copy(c, c)
		}()
	}
}

func TestReleases(t *testing.T) {
	for _, client := range []string{"v1", "current"} {
		for _, exit := range []string{"v1", "current"} {
			t.Run("client-"+client+"_exit-"+exit, func(t *testing.T) {
				check(t, client == "v1", exit == "v1")
			})
		}
	}
}

func check(t *testing.T, oldClient, oldExit bool) {
	wantProof := !oldClient && !oldExit
	wantSettings := wantProof || oldpipe.SupportsSettingsForTest()
	wantWindow := wantProof || oldpipe.SupportsWindowForTest()
	wantDials := legacyLimit
	if wantSettings {
		wantDials = session.DefaultMaxStreams
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	origin.SetDeadline(deadline)
	payload := make([]byte, 2<<20)
	rand.Read(payload)
	// Require FIN at the service and echo the entire upload. The extra byte
	// catches duplicate delivery even if it occurs at the very end.
	done := make(chan error, 1)
	cut := make(chan struct{})
	go func() {
		c, err := origin.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(deadline)
		go acceptEchoes(origin, wantDials-1, deadline)
		data, err := io.ReadAll(io.LimitReader(c, int64(len(payload)+1)))
		if err == nil && !bytes.Equal(data, payload) {
			err = errors.New("upload differs at origin")
		}
		// Hold back the tail so a large negotiated window cannot buffer
		// the entire response on A before the client cuts the socket.
		tail := len(data) * 3 / 4
		if err == nil {
			_, err = c.Write(data[:tail])
		}
		if err == nil {
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-cut:
				_, err = c.Write(data[tail:])
			}
		}
		done <- err
	}()
	var dials atomic.Int32
	dial := func(ctx context.Context, id, network, addr string) (net.Conn, error) {
		if id != "fixture" || network != "tcp" || addr != origin.Addr().String() || dials.Add(1) > int32(wantDials) {
			return nil, errors.New("unexpected origin dial")
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	var serve func(context.Context, string, io.ReadWriteCloser)
	makeHandler := pipe.Handler
	if oldExit {
		s := oldsession.NewServer(oldsession.ServerConfig{Dial: dial})
		defer s.Close()
		serve, makeHandler = s.Serve, oldpipe.Handler
	} else {
		s := session.NewServer(session.ServerConfig{Dial: dial})
		defer s.Close()
		serve = s.Serve
	}
	var windows, settings, bindings atomic.Int32
	handlePath := func(ctx context.Context, id string, path io.ReadWriteCloser) {
		if p, ok := path.(interface{ MistDevice() bool }); ok && p.MistDevice() {
			t.Error("bearer credential marked as a signed device")
		}
		if p, ok := path.(interface{ MistWindow() bool }); ok && p.MistWindow() {
			windows.Add(1)
		}
		if p, ok := path.(interface{ MistSettings() bool }); ok && p.MistSettings() {
			settings.Add(1)
		}
		if p, ok := path.(interface{ MistResumeBinding() []byte }); ok {
			if binding := p.MistResumeBinding(); binding != nil {
				if len(binding) != 32 {
					t.Errorf("unexpected resume binding length %d", len(binding))
				}
				bindings.Add(1)
			}
		}
		serve(ctx, id, path)
	}
	roots := x509.NewCertPool()
	start := func(count, opens *atomic.Int32) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/mist/v1" || r.ProtoMajor != 2 || r.TLS == nil ||
				r.TLS.Version != tls.VersionTLS13 || r.TLS.NegotiatedProtocol != "h2" {
				t.Error("unexpected HTTPS path or TLS/HTTP version")
				return
			}
			count.Add(1)
			offer := r.Header.Values("Mist-Resume")
			if oldClient && len(offer) != 0 || !oldClient && (len(offer) != 1 || offer[0] != "proof-v1") {
				t.Error("unexpected Mist-Resume offer")
			}
			body := &observedBody{ReadCloser: r.Body, opens: opens, codec: frame.Codec{Settings: wantSettings}}
			r.Body = body
			auth := func(key string) (string, bool) {
				body.authenticated = true
				return "fixture", key == "test-key"
			}
			// A dual-mode exit must accept old credentials without dispatching
			// them as device identifiers.
			if oldClient && !oldExit {
				pipe.HandlerWithDevices(auth, func(string) (ed25519.PublicKey, bool) {
					t.Error("unexpected device lookup for a v1 credential")
					return nil, false
				}, handlePath).ServeHTTP(w, r)
				return
			}
			makeHandler(auth, handlePath).ServeHTTP(w, r)
		}))
		s.EnableHTTP2 = true
		s.StartTLS()
		roots.AddCert(s.Certificate())
		return s
	}
	var hitsA, hitsB, opensA, opensB atomic.Int32
	a, b := start(&hitsA, &opensA), start(&hitsB, &opensB)
	defer a.Close()
	defer b.Close()
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}}
	defer hc.CloseIdleConnections()
	urls := []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}
	var client interface {
		Close() error
		DialContext(context.Context, string, string) (net.Conn, error)
	}
	if oldClient {
		client, err = legacy.NewClient(ctx, urls, "test-key", hc)
	} else {
		client, err = mist.NewClient(ctx, urls, "test-key", hc)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := client.DialContext(ctx, "tcp", origin.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	var peers []net.Conn
	for i := 1; i < wantDials; i++ {
		peer, err := client.DialContext(ctx, "tcp", origin.Addr().String())
		if err != nil {
			t.Fatalf("stream %d: %v", i+1, err)
		}
		defer peer.Close()
		peer.SetDeadline(deadline)
		peers = append(peers, peer)
	}
	checkPath := func(path byte) {
		t.Helper()
		if c, ok := client.(*session.Client); ok {
			stats := c.Stats()
			if stats.DeviceAuthenticated || stats.Negotiated != wantSettings || stats.ProtectedResume != wantProof ||
				stats.StreamLimit != wantDials || stats.Streams != wantDials {
				t.Fatalf("path %c client stats %+v, want negotiated=%t protected=%t limit=%d streams=%d",
					path, stats, wantSettings, wantProof, wantDials, wantDials)
			}
		}
		capacity := session.ErrCapacity
		if oldClient {
			capacity = oldsession.ErrCapacity
		}
		extra, err := client.DialContext(ctx, "tcp", origin.Addr().String())
		if extra != nil {
			extra.Close()
			t.Fatalf("path %c accepted stream %d", path, wantDials+1)
		}
		if !errors.Is(err, capacity) {
			t.Fatalf("path %c stream %d: got %v, want ErrCapacity", path, wantDials+1, err)
		}
		for i, peer := range peers {
			want := []byte{path, byte(i)}
			if _, err := peer.Write(want); err != nil {
				t.Fatalf("path %c stream %d write: %v", path, i+2, err)
			}
			var echo [2]byte
			if _, err := io.ReadFull(peer, echo[:]); err != nil || !bytes.Equal(echo[:], want) {
				t.Fatalf("path %c stream %d echo %x, want %x, err %v", path, i+2, echo, want, err)
			}
		}
	}
	checkPath('A')
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	mid := len(got) / 2
	if _, err := io.ReadFull(conn, got[:mid]); err != nil {
		t.Fatal(err)
	}
	if hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatal("expected only A before cut")
	}
	a.CloseClientConnections()
	close(cut)
	if _, err := io.ReadFull(conn, got[mid:]); err != nil {
		t.Fatal(err)
	}
	checkPath('B')
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected EOF after download, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("bytes each way=%d requests A/B=%d/%d origin dials=%d window paths=%d settings paths=%d protected paths=%d",
		len(got), hitsA.Load(), hitsB.Load(), dials.Load(), windows.Load(), settings.Load(), bindings.Load())
	checkPaths := func(feature string, got int32, enabled bool) {
		t.Helper()
		if enabled && got != 2 || !enabled && got != 0 {
			t.Fatalf("%s on %d paths, want enabled=%t on both", feature, got, enabled)
		}
	}
	checkPaths("window-v1", windows.Load(), wantWindow)
	checkPaths("tlv-v1", settings.Load(), wantSettings)
	checkPaths("proof-v1", bindings.Load(), wantProof)
	// RESUME replays the live OPENs but must not dial the origins again.
	if opensA.Load() != int32(wantDials) || opensB.Load() != int32(wantDials) {
		t.Fatalf("OPEN records at exit A/B = %d/%d, want %d on each", opensA.Load(), opensB.Load(), wantDials)
	}
	if !bytes.Equal(got, payload) || hitsA.Load() != 1 || hitsB.Load() != 1 || dials.Load() != int32(wantDials) {
		t.Fatal("integrity or path invariant failed")
	}
}
