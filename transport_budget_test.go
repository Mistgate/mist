package mist

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

func TestHandshakeBudgetWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newHandshakeBudget(session.Options{})
		key := handshakePeer{"a.test", "127.0.0.1"}
		if !b.allow(key) {
			t.Fatal("first attempt denied")
		}
		time.Sleep(3 * time.Second)
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				if b.allow(key) {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		if accepted.Load() != 5 || !b.allow(handshakePeer{"a.test", "127.0.0.2"}) ||
			!b.allow(handshakePeer{"b.test", "127.0.0.1"}) {
			t.Fatal("concurrent budget split or shared between unrelated peers")
		}
		time.Sleep(2 * time.Second)
		if !b.allow(key) || b.allow(key) {
			t.Fatal("only the oldest attempt should have expired")
		}
		time.Sleep(5 * time.Second)
		if !b.allow(key) || len(b.attempts) != 1 {
			t.Fatal("stale destinations retained")
		}
	})
}

// Real sockets on distinct ports of the same IP must share the same budget.
// A rejected handshake never reaches the TLS peer.
func TestHandshakeBudgetH2(t *testing.T) {
	var hellos atomic.Int32
	first := pathServer(t, http.NotFoundHandler(), &hellos)
	second := pathServer(t, http.NotFoundHandler(), &hellos)
	roots := x509.NewCertPool()
	roots.AddCert(first.Certificate())
	roots.AddCert(second.Certificate())
	template := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}
	b := newHandshakeBudget(session.Options{HandshakeLimit: 2, HandshakeWindow: time.Minute})
	for i, url := range []string{first.URL, second.URL, first.URL} {
		tr := pathTransport(template)
		b.install(t.Context(), tr, "127.0.0.1")
		_, err := pipe.Dial(t.Context(), &http.Client{Transport: tr}, url+"/mist/v1", "fixture")
		tr.CloseIdleConnections()
		want := pipe.ErrProtocol
		if i == 2 {
			want = ErrHandshakeLimit
		}
		if !errors.Is(err, want) {
			t.Fatalf("attempt %d: want %v, got %v", i, want, err)
		}
	}
	if hellos.Load() != 2 {
		t.Fatalf("got %d TLS starts", hellos.Load())
	}
}

func TestHandshakeBudgetResolvedPeer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	b := newHandshakeBudget(session.Options{HandshakeLimit: 1})
	try := func(alias, sni string) error {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: sni},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, ln.Addr().String())
			},
		}
		b.install(t.Context(), tr, alias)
		conn, err := tr.DialContext(t.Context(), "tcp", alias+":443")
		if conn != nil {
			conn.Close()
		}
		return err
	}
	if err := try("a.test", "EDGE.test."); err != nil {
		t.Fatal(err)
	}
	if err := try("b.test", "edge.test"); !errors.Is(err, ErrHandshakeLimit) {
		t.Fatalf("alias bypassed the same SNI and socket IP: %v", err)
	}
	if err := try("b.test", "other.test"); err != nil {
		t.Fatalf("unrelated SNI blocked: %v", err)
	}
}

func TestHandshakeBudgetDialHooks(t *testing.T) {
	b := newHandshakeBudget(session.Options{HandshakeLimit: 1})
	unreachable := errors.New("offline")
	calls := 0
	tr := &http.Transport{
		Dial: func(_, _ string) (net.Conn, error) {
			calls++
			return nil, unreachable
		},
		DialTLS: func(_, _ string) (net.Conn, error) {
			calls++
			return nil, unreachable
		},
	}
	b.install(t.Context(), tr, "Entry.Test.")
	for range 3 {
		if _, err := tr.DialContext(t.Context(), "tcp", "entry.test:443"); !errors.Is(err, unreachable) {
			t.Fatal("ordinary TCP error was charged as a TLS start")
		}
	}
	if _, err := tr.DialTLSContext(t.Context(), "tcp", "entry.test:443"); !errors.Is(err, unreachable) {
		t.Fatal("legacy TLS dialer was bypassed")
	}
	if _, err := tr.DialTLSContext(t.Context(), "tcp", "entry.test:8443"); !errors.Is(err, ErrHandshakeLimit) || calls != 4 {
		t.Fatal("TLS hook was not charged before calling it")
	}
}

func TestBudgetCancelsDetachedDial(t *testing.T) {
	path, cancel := context.WithCancel(t.Context())
	defer cancel()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	newHandshakeBudget(session.Options{}).install(path, tr, "entry.test")
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if _, err := tr.DialContext(ctx, "tcp", "entry.test:443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("path cancellation did not interrupt the detached dial: %v", err)
	}
}

// Cancel a losing candidate while the parent and winning link remain live.
// Exercise both net/http's detached dial and its in-progress TLS handshake.
func TestStaggeredHTTPCancellation(t *testing.T) {
	for _, block := range []string{"dial", "tls"} {
		t.Run(block, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			exit := session.NewServer(session.ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
				return nil, session.ErrRefused
			}})
			defer exit.Close()
			b := pathServer(t, pipe.Handler(func(k string) (string, bool) {
				return "device", k == "token"
			}, exit.Serve), new(atomic.Int32))
			roots := x509.NewCertPool()
			roots.AddCert(b.Certificate())
			stopped := make(chan struct{})
			var primary atomic.Int32
			const a = "127.0.0.1:1"
			tr := &http.Transport{
				ForceAttemptHTTP2: true,
				TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
				DialContext: func(dial context.Context, network, addr string) (net.Conn, error) {
					if addr != a {
						return new(net.Dialer).DialContext(dial, network, addr)
					}
					if primary.Add(1) != 1 {
						return nil, errors.New("unexpected retry")
					}
					if block == "dial" {
						<-dial.Done()
						close(stopped)
						return nil, dial.Err()
					}
					client, blackhole := net.Pipe()
					context.AfterFunc(ctx, func() { blackhole.Close() })
					go func() {
						defer close(stopped)
						defer blackhole.Close()
						io.Copy(io.Discard, blackhole)
					}()
					return client, nil
				},
			}
			paths := []string{"https://" + a + "/mist/v1", b.URL + "/mist/v1"}
			cl, err := NewClientWithOptions(ctx, paths, "token", &http.Client{Transport: tr}, session.Options{
				// Longer than the parent deadline, so a sequential retry cannot pass.
				OpenTimeout: 10 * time.Second, Stagger: 50 * time.Millisecond, FailbackDelay: -1,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()
			select {
			case <-stopped:
			case <-time.After(time.Second):
				t.Fatal("abandoned path retained the opening operation")
			}
			if st := cl.Stats(); ctx.Err() != nil || st.Epoch != 1 || !st.Connected || st.Path != b.Listener.Addr().String() || primary.Load() != 1 {
				t.Fatalf("unexpected winner or extra session attempt: %+v", st)
			}
		})
	}
}
