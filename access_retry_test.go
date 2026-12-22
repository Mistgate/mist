package mist

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Inject one real backend outage, either on START or on the first attempt
// to recover an existing TCP stream. Only the test HTTPS peer is reachable.
func TestAccessStoreRetry(t *testing.T) {
	for _, phase := range []string{"start", "resume"} {
		for _, check := range []string{"credential", "lookup", "before-claim", "after-claim"} {
			t.Run(phase+"/"+check, func(t *testing.T) {
				testStoreRetry(t, phase, check)
			})
		}
	}
}

func testStoreRetry(t *testing.T, phase, check string) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const owner = "exact-id"
	var dials, attempts, checks, failed atomic.Int32
	unavailable := errors.New("temporary backend failure")
	var ready atomic.Bool
	outage := func(ctx context.Context, at string) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("backend check missing deadline")
		}
		if at == check && ready.Load() == (phase == "resume") && failed.CompareAndSwap(0, 1) {
			return unavailable
		}
		return nil
	}
	exit := session.NewServer(session.ServerConfig{
		CheckAccess: func(ctx context.Context, id string) error {
			if id != owner {
				t.Errorf("unexpected principal %q", id)
				return session.ErrRefused
			}
			if checks.Add(1)%2 == 1 {
				return outage(ctx, "before-claim")
			}
			return outage(ctx, "after-claim")
		},
		Dial: func(_ context.Context, id, network, target string) (net.Conn, error) {
			if id != owner || network != "tcp" || target != "echo.test:443" || dials.Add(1) != 1 {
				return nil, session.ErrRefused
			}
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		},
	})
	defer exit.Close()
	auth := pipe.Authenticator{
		Lookup: func(ctx context.Context, id string) (pipe.DeviceRecord, error) {
			if id != owner || check == "credential" {
				return pipe.DeviceRecord{}, pipe.ErrUnauthorized
			}
			return pipe.DeviceRecord{ID: owner, PublicKey: pub}, outage(ctx, "lookup")
		},
		Authorize: func(ctx context.Context, token string) (string, error) {
			if check != "credential" || token != "fixture" {
				return "", pipe.ErrUnauthorized
			}
			return owner, outage(ctx, "credential")
		},
	}
	h := pipe.NewAdmission(pipe.AdmissionConfig{MaxPending: 1}).HandlerWithAuth(auth, exit.Serve)
	srv := pathServer(t, h, &attempts)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	hc := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	defer hc.CloseIdleConnections()
	urls := []string{srv.URL + "/mist/v1"}
	opts := session.Options{RetryBudget: 3 * time.Second}
	var c *session.Client
	if check == "credential" {
		c, err = NewClientWithOptions(ctx, urls, "fixture", hc, opts)
	} else {
		c, err = NewDeviceClientWithOptions(ctx, urls, pipe.Device{ID: owner, PrivateKey: priv}, hc, opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialContext(ctx, "tcp", "echo.test:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	echo := func(seq byte) {
		t.Helper()
		if _, err := conn.Write([]byte{seq}); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != seq {
			t.Fatalf("echo %d: %v", seq, err)
		}
	}
	echo(1)
	ready.Store(true)
	srv.CloseClientConnections()
	echo(2)
	s := c.Stats()
	if !s.Connected || !s.ProtectedResume || s.DeviceAuthenticated != (check != "credential") || s.Resumes != 1 || failed.Load() != 1 || attempts.Load() != 3 || exit.ResumeReuses() != 0 || dials.Load() != 1 || exit.Counts()[owner] != 1 {
		t.Fatalf("unexpected recovery: %+v, failures=%d TLS=%d dials=%d reuses=%d", s, failed.Load(), attempts.Load(), dials.Load(), exit.ResumeReuses())
	}
}

func TestAccessRefusalIsFinal(t *testing.T) {
	for _, step := range []int32{1, 2} {
		t.Run(fmt.Sprintf("check%d", step), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			var checks, attempts atomic.Int32
			s := session.NewServer(session.ServerConfig{
				Dial: func(context.Context, string, string, string) (net.Conn, error) { return nil, session.ErrRefused },
				CheckAccess: func(context.Context, string) error {
					if checks.Add(1) == step {
						return fmt.Errorf("revoked: %w", session.ErrRefused)
					}
					return nil
				},
			})
			defer s.Close()
			srv := pathServer(t, pipe.Handler(func(string) (string, bool) { return "owner", true }, s.Serve), &attempts)
			c, err := NewClient(ctx, []string{srv.URL + "/mist/v1"}, "fixture", srv.Client())
			if c != nil || !errors.Is(err, session.ErrRefused) || attempts.Load() != 1 || len(s.Counts()) != 0 {
				t.Fatalf("denial: client=%v err=%v attempts=%d entries=%d", c != nil, err, attempts.Load(), len(s.Counts()))
			}
		})
	}
}
