package frame

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func TestWindowWire(t *testing.T) {
	// WINDOW for stream 7, epoch 2, exclusive end 1 MiB.
	wire, err := hex.DecodeString("011000000000000700000000000000020000000000100000")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Write(&b, Record{Kind: Window, ID: 7, Epoch: 2, Pos: 1 << 20}); err != nil || !bytes.Equal(b.Bytes(), wire) {
		t.Fatalf("wire=%x err=%v", b.Bytes(), err)
	}
	if r, err := Read(&b); err != nil || r.Kind != Window || r.ID != 7 || r.Pos != 1<<20 || r.Epoch != 2 || len(r.Body) != 0 {
		t.Fatalf("record=%+v err=%v", r, err)
	}
	for _, invalid := range []Record{
		{Kind: Window, Epoch: 1, Pos: 10},
		{Kind: Window, Epoch: 1, ID: 2},
		{Kind: Window, Epoch: 1, ID: 2, Pos: 10, Body: []byte{0}},
	} {
		if !errors.Is(Write(io.Discard, invalid), ErrFrame) {
			t.Fatalf("accepted invalid credit: %+v", invalid)
		}
	}
	wire[3] = 1
	if _, err := Read(bytes.NewReader(wire)); !errors.Is(err, ErrFrame) {
		t.Fatalf("expected rejection before reading body, got %v", err)
	}
}
