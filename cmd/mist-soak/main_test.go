package main

import (
	"context"
	"testing"
	"time"
)

func TestIndependentAccountsAndSmallFileCut(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	r := report{Idle: 8, Active: 2, Limit: 10, BytesPerFile: 1 << 20}
	r.measure(ctx, 0, true)
	if len(r.Errors) != 0 || len(r.Transfers) != 4 || r.UnexpectedSessions != 0 {
		t.Fatalf("unexpected soak result: %+v", r)
	}
	for _, tr := range r.Transfers {
		// Without a cut 256 KiB from a loopback buffer can read within one tick of
		// the Windows monotonic clock, so only a cut must take measurable time.
		if tr.Error != "" || tr.MidpointTo256KiBMS < 0 || tr.Cut && tr.MidpointTo256KiBMS == 0 || tr.Bytes != r.BytesPerFile || tr.SHA256 != r.ExpectedSHA256[tr.Device] {
			t.Fatalf("bad transfer: %+v", tr)
		}
	}
	end := r.Samples[len(r.Samples)-1]
	if end.Phase != "stopped" || end.Sessions != 0 || end.OpenOrigins != 0 || end.TCPConnections != 0 {
		t.Fatalf("resources leaked: %+v", end)
	}
}

func TestTransferValidation(t *testing.T) {
	for _, tt := range []struct {
		x    transfer
		want string
	}{
		{transfer{Bytes: 4, SHA256: "ok", EpochBefore: 1, EpochAfter: 1}, ""},
		{transfer{Bytes: 4, SHA256: "ok", EpochBefore: 1, EpochAfter: 2, Cut: true}, ""},
		{transfer{Bytes: 4, SHA256: "ok", EpochBefore: 1, EpochAfter: 2}, "wrong path epoch"},
		{transfer{Bytes: 4, SHA256: "ok", EpochBefore: 1, EpochAfter: 1, Cut: true}, "wrong path epoch"},
		{transfer{Bytes: 3, SHA256: "ok"}, "length mismatch"},
		{transfer{Bytes: 5, SHA256: "ok"}, "length mismatch"},
		{transfer{Bytes: 4, SHA256: "bad"}, "sha256 mismatch"},
		{transfer{Error: "request"}, "request"},
	} {
		tt.x.validate(4, "ok")
		if tt.x.Error != tt.want {
			t.Fatalf("got %q, want %q", tt.x.Error, tt.want)
		}
	}
}
