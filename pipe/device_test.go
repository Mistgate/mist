package pipe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func testDevice(t *testing.T) (Device, ed25519.PublicKey) {
	t.Helper()
	pub, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Device{ID: "test-device", PrivateKey: secret}, pub
}

func TestDeviceAndLegacyShareRoute(t *testing.T) {
	dev, pub := testDevice(t)
	type peer struct {
		id     string
		stream *stream
	}
	peers := make(chan peer, 1)
	var legacyCalls atomic.Int32
	h := HandlerWithDevices(func(k string) (string, bool) {
		legacyCalls.Add(1)
		return authorize(k)
	}, func(id string) (ed25519.PublicKey, bool) {
		return pub, id == dev.ID
	}, func(ctx context.Context, id string, rw io.ReadWriteCloser) {
		peers <- peer{id, rw.(*stream)}
		io.Copy(rw, rw)
	})
	srv, ctx := endpoint(t, h)
	var previous []byte
	for _, signed := range []bool{true, false, true} {
		var rw io.ReadWriteCloser
		var err error
		want := "device-1"
		if signed {
			rw, err = DialDevice(ctx, srv.Client(), srv.URL, dev)
			want = dev.ID
		} else {
			rw, err = Dial(ctx, srv.Client(), srv.URL, key)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer rw.Close()
		p := await(t, peers)
		if p.id != want {
			t.Fatal("wrong authenticated principal")
		}
		binding, err := ChannelBinding(rw)
		if err != nil || len(binding) != 32 || bytes.Equal(previous, binding) {
			t.Fatal("expected unique per-stream channel binding")
		}
		for _, s := range []*stream{rw.(*stream), p.stream} {
			b := s.MistResumeBinding()
			if s.MistDevice() != signed || !s.MistSettings() || !bytes.Equal(b, binding) {
				t.Fatal("negotiated authentication or resume binding mismatch")
			}
			b[0] ^= 1
			if !bytes.Equal(s.MistResumeBinding(), binding) {
				t.Fatal("mutable binding")
			}
		}
		previous = binding
		if _, err := rw.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		var got [2]byte
		if _, err := io.ReadFull(rw, got[:]); err != nil || string(got[:]) != "hi" {
			t.Fatal("framing after authentication")
		}
	}
	if legacyCalls.Load() != 1 {
		t.Fatal("wrong credential path")
	}
}

func replyDeviceHeaders(h http.Header) {
	h.Set("Content-Type", mediaType)
	h.Set("Mist-Settings", "tlv-v1")
	h.Set("Mist-Resume", "proof-v1")
	h.Set("Mist-Auth", "ed25519-v1")
}

// Use the same challenge on two distinct local TLS connections. Independently
// check the wire contract and the server's rejection of the old transcript.
func TestDeviceExporterAndReplay(t *testing.T) {
	dev, pub := testDevice(t)
	var previous []byte
	for range 2 {
		proof := make(chan []byte, 1)
		srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			replyDeviceHeaders(w.Header())
			nonce := bytes.Repeat([]byte{0x71}, 32)
			w.Write(append([]byte{1}, nonce...))
			w.(http.Flusher).Flush()
			wire := make([]byte, 2+len(dev.ID)+ed25519.SignatureSize)
			if _, err := io.ReadFull(r.Body, wire); err != nil {
				t.Error(err)
				return
			}
			identity := binary.BigEndian.AppendUint16(nil, uint16(len(dev.ID)))
			identity = append(identity, dev.ID...)
			binding, err := r.TLS.ExportKeyingMaterial("EXPORTER-mist-auth", nonce, 32)
			input := append([]byte("mist-pipe-v1 auth"), binding...)
			if err != nil || !bytes.Equal(wire[:len(identity)], identity) || !ed25519.Verify(pub, append(input, identity...), wire[len(identity):]) {
				t.Error("device proof does not match the wire contract")
				return
			}
			lookup := func(string) (ed25519.PublicKey, bool) { return pub, true }
			verify := func(data, challenge []byte) bool {
				q := r.Clone(r.Context())
				q.Body = io.NopCloser(bytes.NewReader(data))
				_, err := legacyAuthenticator(nil, lookup).authenticateDevice(q, challenge)
				return err == nil
			}
			modified := bytes.Clone(wire)
			modified[2] ^= 1
			if !verify(wire, nonce) || verify(modified, nonce) || verify(wire, make([]byte, 32)) || previous != nil && verify(previous, nonce) {
				t.Error("proof must bind device ID, challenge and TLS connection")
			}
			w.Write([]byte{1})
			w.(http.Flusher).Flush()
			proof <- wire
			<-r.Context().Done()
		}))
		rw, err := DialDevice(ctx, srv.Client(), srv.URL, dev)
		if err != nil {
			t.Fatal(err)
		}
		previous = await(t, proof)
		rw.Close()
	}
}

func TestDeviceNoFallback(t *testing.T) {
	dev, pub := testDevice(t)
	var calls atomic.Int32
	h := HandlerWithDevices(func(string) (string, bool) {
		calls.Add(1)
		return dev.ID, true
	}, func(id string) (ed25519.PublicKey, bool) {
		if id == "short-key" {
			return pub[:1], true
		}
		return pub, id == dev.ID
	}, func(context.Context, string, io.ReadWriteCloser) { t.Error("accepted invalid device") })
	srv, ctx := endpoint(t, h)
	other, _ := testDevice(t)
	for _, wrong := range []Device{
		other,
		{ID: "short-key", PrivateKey: dev.PrivateKey},
		{ID: "unknown", PrivateKey: dev.PrivateKey},
		{ID: "", PrivateKey: dev.PrivateKey},
		{ID: strings.Repeat("x", credentialLimit+1), PrivateKey: dev.PrivateKey},
		{ID: dev.ID, PrivateKey: dev.PrivateKey[:1]},
		{ID: dev.ID, PrivateKey: make(ed25519.PrivateKey, ed25519.PrivateKeySize)},
	} {
		if _, err := DialDevice(ctx, srv.Client(), srv.URL, wrong); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("invalid device: %v", err)
		}
	}
	legacy, lc := endpoint(t, Handler(authorize, func(context.Context, string, io.ReadWriteCloser) { t.Error("legacy fallback") }))
	if _, err := DialDevice(lc, legacy.Client(), legacy.URL, dev); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unexpected legacy response: %v", err)
	}
	only, oc := endpoint(t, HandlerWithDevices(nil, func(string) (ed25519.PublicKey, bool) { return pub, true }, func(context.Context, string, io.ReadWriteCloser) { t.Error("signed-only fallback") }))
	if _, err := Dial(oc, only.Client(), only.URL, key); !errors.Is(err, ErrProtocol) {
		t.Fatalf("signed-only endpoint: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("tried an opaque credential after invalid proof")
	}
}

func TestDeviceRequestBounds(t *testing.T) {
	for _, wire := range []string{"\x00", "\x00\x00", "\x10\x01", "\x00\x02x", "\x00\x01x" + strings.Repeat("s", 63)} {
		req := &http.Request{Body: io.NopCloser(strings.NewReader(wire))}
		if _, err := legacyAuthenticator(nil, func(string) (ed25519.PublicKey, bool) {
			t.Error("malformed response reached key lookup")
			return nil, false
		}).authenticateDevice(req, nil); err == nil {
			t.Fatal("accepted malformed proof")
		}
	}
}

func TestDeviceRejectsAmbiguousRequests(t *testing.T) {
	dev, pub := testDevice(t)
	h := HandlerWithDevices(func(string) (string, bool) {
		t.Error("legacy credential parser invoked")
		return "", false
	}, func(string) (ed25519.PublicKey, bool) {
		t.Error("device key lookup invoked")
		return pub, true
	}, func(context.Context, string, io.ReadWriteCloser) { t.Error("accepted invalid request") })
	for _, header := range []string{"Mist-Auth", "Mist-Resume", "Mist-Settings"} {
		t.Run(header, func(t *testing.T) {
			srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Header.Add(header, r.Header.Get(header))
				h.ServeHTTP(w, r)
			}))
			if _, err := DialDevice(ctx, srv.Client(), srv.URL, dev); !errors.Is(err, ErrProtocol) {
				t.Fatalf("ambiguous request: %v", err)
			}
		})
	}
}

func TestDeviceIncompleteOffer(t *testing.T) {
	dev, _ := testDevice(t)
	for _, header := range []string{"Mist-Auth", "Mist-Settings", "Mist-Resume"} {
		for _, bad := range []string{"absent", "duplicate", "unknown"} {
			t.Run(header+"/"+bad, func(t *testing.T) {
				n := make(chan int, 1)
				srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					replyDeviceHeaders(w.Header())
					switch bad {
					case "absent":
						w.Header().Del(header)
					case "duplicate":
						w.Header().Add(header, w.Header().Get(header))
					case "unknown":
						w.Header().Set(header, "future")
					}
					w.Write(append([]byte{1}, make([]byte, 32)...))
					w.(http.Flusher).Flush()
					buf := make([]byte, 1)
					size, _ := r.Body.Read(buf)
					n <- size
				}))
				if _, err := DialDevice(ctx, srv.Client(), srv.URL, dev); !errors.Is(err, ErrProtocol) {
					t.Fatalf("invalid headers: %v", err)
				}
				if await(t, n) != 0 {
					t.Fatal("sent a proof before confirming all capabilities")
				}
			})
		}
	}
}

func TestDeviceUnverifiedPeer(t *testing.T) {
	dev, _ := testDevice(t)
	var calls atomic.Int32
	srv, ctx := endpoint(t, HandlerWithDevices(nil, func(string) (ed25519.PublicKey, bool) {
		calls.Add(1)
		return nil, false
	}, func(context.Context, string, io.ReadWriteCloser) { t.Error("unverified peer") }))
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test only
	tr.ForceAttemptHTTP2 = true
	defer tr.CloseIdleConnections()
	if _, err := DialDevice(ctx, &http.Client{Transport: tr}, srv.URL, dev); !errors.Is(err, ErrProtocol) || calls.Load() != 0 {
		t.Fatal("proof sent over unverified TLS")
	}
}

func TestResumeBindingRequiresBothExtensions(t *testing.T) {
	for _, header := range []string{"Mist-Resume", "Mist-Settings"} {
		for _, bad := range []string{"absent", "duplicate"} {
			t.Run(header+"/"+bad, func(t *testing.T) {
				peer := make(chan io.ReadWriteCloser, 1)
				h := Handler(authorize, func(_ context.Context, _ string, rw io.ReadWriteCloser) {
					peer <- rw
					io.Copy(rw, rw)
				})
				srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Mist-Resume", "proof-v1")
					if bad == "absent" {
						r.Header.Del(header)
					} else {
						r.Header.Add(header, r.Header.Get(header))
					}
					h.ServeHTTP(w, r)
				}))
				for _, rw := range []io.ReadWriteCloser{open(t, srv, ctx), await(t, peer)} {
					if rw.(*stream).MistResumeBinding() != nil {
						t.Fatal("unexpected proof-v1 binding")
					}
				}
			})
		}
	}
}
