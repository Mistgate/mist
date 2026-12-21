package pipe

import (
	"context"
	"io"
	"net/http"
	"slices"
	"testing"
)

func TestSettingsNegotiation(t *testing.T) {
	const header = "Mist-Settings"
	offer := []string{"tlv-v1"}
	for _, tc := range []struct {
		name     string
		fields   []string
		window   bool
		settings bool
	}{
		{"both", offer, true, true},
		{"settings-only", offer, false, true},
		{"window-only", nil, true, false},
		{"base-v1", nil, false, false},
		{"unknown", []string{"tlv-v2"}, true, false},
		{"case", []string{"TLV-v1"}, true, false},
		{"duplicates", []string{"tlv-v1", "tlv-v1"}, true, false},
		{"mixed", []string{"tlv-v1", "tlv-v2"}, true, false},
		{"merged", []string{"tlv-v1, tlv-v1"}, true, false},
	} {
		setHeaders := func(h http.Header) {
			h.Del("Mist-Flow")
			if tc.window {
				h.Set("Mist-Flow", "window-v1")
			}
			h.Del(header)
			for _, value := range tc.fields {
				h.Add(header, value)
			}
		}
		check := func(t *testing.T, rw io.ReadWriteCloser) {
			t.Helper()
			checkWindow(t, rw, tc.window)
			s, ok := rw.(interface{ MistSettings() bool })
			if !ok || s.MistSettings() != tc.settings {
				t.Fatalf("stream %T: expected MistSettings() = %v", rw, tc.settings)
			}
		}
		t.Run(tc.name+"/offer", func(t *testing.T) {
			peer := make(chan io.ReadWriteCloser, 1)
			h := Handler(authorize, func(ctx context.Context, _ string, rw io.ReadWriteCloser) {
				peer <- rw
				io.Copy(rw, rw)
			})
			srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Values(header); !slices.Equal(got, offer) {
					t.Errorf("client sent %q, want %q", got, offer)
				}
				setHeaders(r.Header)
				w.Header().Set(header, "tlv-v1") // ignore stale middleware defaults
				h.ServeHTTP(w, r)
			}))
			check(t, open(t, srv, ctx))
			check(t, await(t, peer))
		})
		t.Run(tc.name+"/reply", func(t *testing.T) {
			// A peer using the original credential, status and nonce format.
			srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", mediaType)
				setHeaders(w.Header())
				w.(http.Flusher).Flush()
				if _, err := legacyAuthenticator(authorize, nil).authenticate(r.Context(), r.Body); err != nil {
					t.Error("invalid credentials")
					return
				}
				ack := [1 + bindingSize]byte{1}
				w.Write(ack[:])
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			check(t, open(t, srv, ctx))
		})
	}
}
