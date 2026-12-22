package pipe

import (
	"context"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A credential that misses the deadline has not been judged. The read timer
// can fire just before the context and write timers, so many paths are needed
// to catch a final refusal slipping out between them.
func TestLateCredentialIsNotRefused(t *testing.T) {
	t.Parallel()
	srv, _ := endpoint(t, Handler(authorize, func(context.Context, string, io.ReadWriteCloser) { t.Error("served without a credential") }))
	var refused, failed atomic.Int32
	var wg sync.WaitGroup
	for i := range 500 {
		wg.Go(func() {
			time.Sleep(time.Duration(i) * time.Millisecond)
			body, sender := io.Pipe()
			defer sender.Close()
			req, err := http.NewRequest(http.MethodPost, srv.URL, body)
			if err != nil {
				failed.Add(1)
				return
			}
			req.Header.Set("Content-Type", mediaType)
			resp, err := srv.Client().Do(req)
			if err != nil {
				failed.Add(1)
				return
			}
			defer resp.Body.Close()
			var verdict [1]byte
			if n, _ := io.ReadFull(resp.Body, verdict[:]); n != 0 {
				refused.Add(1)
			}
		})
	}
	wg.Wait()
	if refused.Load() != 0 || failed.Load() != 0 {
		t.Fatalf("final verdicts=%d failed requests=%d", refused.Load(), failed.Load())
	}
}
