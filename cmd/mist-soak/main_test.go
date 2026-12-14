package main

import "testing"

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
