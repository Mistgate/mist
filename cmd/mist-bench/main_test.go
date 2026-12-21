package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"testing"
	"time"
)

// A large window can fill the encrypted relay while the primary is silent.
// The path context must be canceled before waiting on a blocked HTTP/2 close.
func TestLargeWindowSilentLoss(t *testing.T) {
	if testing.Short() {
		t.Skip("large HTTP/2 failover")
	}
	body := bytes.Repeat([]byte{0x55, 0x11, 0xf3, 0xa2}, 2<<20)
	for _, upload := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		r := run(ctx, body, 1, 100, true, true, upload)
		cancel()
		if r.Error != "" || r.Epoch != 2 || r.SwitchMS <= 0 || r.OriginOpens != 1 || r.Bytes != len(body) {
			t.Fatalf("failed to resume across a stalled writer: %+v", r)
		}
	}
}

func TestControlAndOutage(t *testing.T) {
	body := bytes.Repeat([]byte{0x5a, 0xe1, 0xc0, 0x04}, 64<<10)
	sum := fmt.Sprintf("%x", sha256.Sum256(body))
	for _, h2 := range []bool{false, true} {
		for _, cut := range []bool{false, true} {
			for _, upload := range []bool{false, true} {
				r := run(t.Context(), body, 1, 20, cut, h2, upload)
				if r.Error != "" || r.Bytes != len(body) || r.SHA256 != sum || r.OriginOpens != 1 ||
					r.Upload != upload || r.TransferMS <= 0 || r.FullMbps <= 0 ||
					math.Abs(r.FullMbps*r.TransferMS*1000-float64(len(body)*8)) > 1e-5 ||
					cut && (r.Epoch != 2 || r.SwitchMS <= 0 || r.Next16KiBMS < 0 || r.PostCutProofMS <= 0 || r.PostCutProofMS < r.Next16KiBMS) ||
					!cut && (r.Epoch != 1 || r.Mbps <= 0 || r.SwitchMS != 0 || r.PostCutProofMS != 0) {
					t.Fatalf("inconsistent benchmark: %+v", r)
				}
			}
		}
	}
}

func TestIdleNeighbors(t *testing.T) {
	body := bytes.Repeat([]byte{0xac}, 1<<20)
	r := runIdle(t.Context(), body, 1, 20, false, true, false, 63, true, 0)
	if r.Error != "" || !r.Negotiated || !r.ProtectedResume || !r.DeviceAuthenticated || r.StreamLimit != 64 || r.Idle != 63 || r.Bytes != len(body) {
		t.Fatalf("idle neighbors: %+v", r)
	}
}
