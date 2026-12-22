package pipe

import (
	"context"
	"io"
	"net/http"
	"slices"
	"testing"
)

func TestWindowNegotiation(t *testing.T) {
	const header = "Mist-Flow"
	offer := []string{"window-v1"}
	for _, tc := range []struct {
		name   string
		fields []string
		want   bool
	}{
		{"enabled", offer, true},
		{"legacy", nil, false},
		{"unknown", []string{"window-v2"}, false},
		{"duplicates", []string{"window-v1", "window-v1"}, false},
		{"mixed", []string{"window-v1", "window-v2"}, false},
		{"merged", []string{"window-v1, window-v1"}, false},
	} {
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
				// Simulate different generations of client at the TLS endpoint.
				r.Header.Del(header)
				for _, value := range tc.fields {
					r.Header.Add(header, value)
				}
				w.Header().Set(header, "window-v1") // ignore any stale middleware default
				h.ServeHTTP(w, r)
			}))
			checkWindow(t, open(t, srv, ctx), tc.want)
			checkWindow(t, await(t, peer), tc.want)
		})
		t.Run(tc.name+"/reply", func(t *testing.T) {
			// A standalone v1 peer replies using only the original body format.
			srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", mediaType)
				for _, value := range tc.fields {
					w.Header().Add(header, value)
				}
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
			checkWindow(t, open(t, srv, ctx), tc.want)
		})
	}
}

func checkWindow(t *testing.T, rw io.ReadWriteCloser, want bool) {
	t.Helper()
	flow, ok := rw.(interface{ MistWindow() bool })
	if !ok || flow.MistWindow() != want {
		t.Fatalf("stream %T: expected MistWindow() = %v", rw, want)
	}
}
