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
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/frame"
	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

type devicePath interface {
	io.ReadWriteCloser
	MistDevice() bool
	MistSettings() bool
	MistWindow() bool
	MistResumeBinding() []byte
}

type lostDeviceWelcome struct {
	devicePath
	dropped *atomic.Bool
}

func (p lostDeviceWelcome) Write(b []byte) (int, error) {
	if len(b) >= frame.Header && b[1] == byte(frame.Welcome) && p.dropped.CompareAndSwap(false, true) {
		// The exit observes a successful write, but the client never gets
		// the newly issued token. A retry will have only the previous one.
		p.devicePath.Close()
		return len(b), nil
	}
	return p.devicePath.Write(b)
}

func TestDeviceFailover(t *testing.T) {
	for _, tc := range []struct {
		name                            string
		loseWelcome, legacy, deny, auto bool
	}{
		{name: "A-to-B"},
		{name: "automatic-return", auto: true},
		{name: "lost-resume-welcome", loseWelcome: true},
		{name: "skip-legacy", legacy: true},
		{name: "device-refused", deny: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			addr, active, accepted := streamEchoServer(t, deadline)
			exit := session.NewServer(session.ServerConfig{Dial: func(ctx context.Context, id, network, target string) (net.Conn, error) {
				if id != "device-1" || network != "tcp" || target != addr {
					return nil, session.ErrRefused
				}
				return new(net.Dialer).DialContext(ctx, network, target)
			}})
			defer exit.Close()
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			device := pipe.Device{ID: "device-1", PrivateKey: key}
			lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == device.ID }
			var helloA, helloB, authB atomic.Int32
			var dropped, unavailable atomic.Bool
			primary := pipe.HandlerWithDevices(nil, lookup, exit.Serve)
			a := pathServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if unavailable.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				primary.ServeHTTP(w, r)
			}), &helloA)
			b := pathServer(t, pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) {
				authB.Add(1)
				return pub, !tc.deny && id == device.ID
			}, func(ctx context.Context, id string, rw io.ReadWriteCloser) {
				if tc.loseWelcome {
					rw = lostDeviceWelcome{rw.(devicePath), &dropped}
				}
				exit.Serve(ctx, id, rw)
			}), &helloB)
			roots := x509.NewCertPool()
			roots.AddCert(a.Certificate())
			roots.AddCert(b.Certificate())
			urls := []string{a.URL + "/mist/v1"}
			legacyBytes := make(chan int, 1)
			if tc.legacy {
				// Model an old endpoint that accepts the POST, then waits
				// for a bearer credential. No bytes may be sent on this path.
				old := pathServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ctrl := http.NewResponseController(w)
					ctrl.SetReadDeadline(deadline)
					w.Header().Set("Content-Type", "application/vnd.mist.pipe.v1")
					w.Header().Set("Mist-Settings", "tlv-v1")
					w.Header().Set("Mist-Flow", "window-v1")
					if ctrl.Flush() != nil {
						return
					}
					var first [1]byte
					n, _ := r.Body.Read(first[:])
					select {
					case legacyBytes <- n:
					case <-ctx.Done():
					}
				}), new(atomic.Int32))
				roots.AddCert(old.Certificate())
				urls = append(urls, old.URL+"/mist/v1")
			}
			urls = append(urls, b.URL+"/mist/v1")
			hc := &http.Client{Transport: &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
			}}
			defer hc.CloseIdleConnections()
			opts := session.Options{}
			switched := make(chan session.PathSwitch, 4)
			if tc.auto {
				opts.FailbackDelay = 400 * time.Millisecond
				opts.OnEvent = func(ev session.PathSwitch) { switched <- ev }
			}
			client, err := NewDeviceClientWithOptions(ctx, urls, device, hc, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			// NewDeviceClient snapshots the caller's key. Subsequent
			// authentications must work even after the caller releases it.
			clear(device.PrivateKey)
			conn, err := client.DialContext(ctx, "tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(deadline)
			send := func(data []byte) {
				t.Helper()
				if n, err := conn.Write(data); err != nil || n != len(data) {
					t.Fatalf("write %d/%d: %v", n, len(data), err)
				}
			}
			receive := func(data []byte) {
				t.Helper()
				got := make([]byte, len(data))
				if n, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, data) {
					t.Fatalf("echo mismatch after %d/%d bytes: %v", n, len(data), err)
				}
			}
			before := streamPayload(1, 1, 4096)
			send(before)
			receive(before)
			if s := client.Stats(); !s.DeviceAuthenticated || !s.ProtectedResume || !s.Negotiated || s.Epoch != 1 || s.Path != a.Listener.Addr().String() {
				t.Fatalf("initial path: %+v", s)
			}
			pending := streamPayload(1, 2, 16<<10)
			if !tc.deny {
				send(pending)
			}
			// A remains unavailable during a lost WELCOME. This forces
			// recovery on B without relying on OS connection refusal timing.
			unavailable.Store(tc.loseWelcome)
			a.CloseClientConnections()
			if tc.deny {
				select {
				case <-client.Done():
				case <-ctx.Done():
					t.Fatal("device refusal did not terminate recovery")
				}
				if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, session.ErrRefused) || helloA.Load() != 1 || authB.Load() != 1 {
					t.Fatalf("refusal: err=%v A hellos=%d B lookups=%d", err, helloA.Load(), authB.Load())
				}
				return
			}
			for {
				s := client.Stats()
				if s.Connected && s.Path == b.Listener.Addr().String() {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatalf("no handoff: %+v", s)
				case <-client.Done():
					t.Fatalf("session ended during handoff: %+v", s)
				case <-time.After(time.Millisecond):
				}
			}
			receive(pending)
			after := streamPayload(1, 3, 16<<10)
			send(after)
			receive(after)
			wantB := int32(1)
			if tc.loseWelcome {
				wantB++
			}
			if tc.legacy {
				select {
				case n := <-legacyBytes:
					if n != 0 {
						t.Fatal("sent authentication data to a legacy path")
					}
				case <-ctx.Done():
					t.Fatal("legacy path was not exercised")
				}
			}
			s := client.Stats()
			if !s.Connected || s.Path != b.Listener.Addr().String() ||
				!s.DeviceAuthenticated || !s.ProtectedResume || !s.Negotiated || s.Streams != 1 ||
				s.Epoch < uint64(1+wantB) || dropped.Load() != tc.loseWelcome ||
				helloB.Load() != wantB || authB.Load() != wantB || exit.Counts()[device.ID] != 1 ||
				accepted.Load() != 1 || active.Load() != 1 {
				t.Fatalf("after handoff: %+v, B hellos=%d lookups=%d dropped=%v accepted=%d active=%d",
					s, helloB.Load(), authB.Load(), dropped.Load(), accepted.Load(), active.Load())
			}
			// A second handoff after traffic on B exercises the rotated
			// token, including when a previous WELCOME was lost.
			unavailable.Store(false)
			if tc.auto {
				for _, want := range []session.SwitchCause{session.CauseTransport, session.CauseFailback} {
					select {
					case ev := <-switched:
						if ev.Cause != want {
							t.Fatalf("want %s, got %+v", want, ev)
						}
					case <-ctx.Done():
						t.Fatalf("missing event %s, stats=%+v", want, client.Stats())
					}
				}
				if got := client.Stats(); got.Failbacks != 1 || got.Switches != 2 || helloA.Load() != 3 || exit.ResumeReuses() != 0 {
					t.Fatalf("bad failback: %+v A hellos=%d reuses=%d", got, helloA.Load(), exit.ResumeReuses())
				}
			} else {
				b.CloseClientConnections()
			}
			back := streamPayload(1, 4, 4096)
			send(back)
			receive(back)
			if got := client.Stats(); !got.Connected || got.Path != a.Listener.Addr().String() ||
				got.Epoch != s.Epoch+1 || !got.DeviceAuthenticated || !got.ProtectedResume ||
				got.Streams != 1 || accepted.Load() != 1 || active.Load() != 1 {
				t.Fatalf("return to A: %+v, accepted=%d active=%d", got, accepted.Load(), active.Load())
			}
		})
	}
}
