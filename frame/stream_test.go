package frame

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestDecoderOwnership(t *testing.T) {
	var wire bytes.Buffer
	records := []Record{
		{Kind: Data, Epoch: 7, ID: 2, Body: []byte("first")},
		{Kind: Packet, Epoch: 7, ID: 3, Pos: 1, Body: []byte("first packet")},
		{Kind: Open, Epoch: 7, ID: 4, Body: []byte("\x01example.org:443")},
		{Kind: Packet, Epoch: 7, ID: 3, Pos: 2, Body: []byte("other packet")},
		{Kind: Data, Epoch: 7, ID: 2, Pos: 5, Body: []byte("last")},
		{Kind: Data, Epoch: 7, ID: 2, Pos: 9, Body: bytes.Repeat([]byte{22}, MaxData)},
	}
	for _, r := range records {
		if err := Write(&wire, r); err != nil {
			t.Fatal(err)
		}
	}

	var d Decoder
	var retained []Record
	for _, want := range records {
		got, err := d.Read(&wire)
		if err != nil || !reflect.DeepEqual(got, want) || cap(got.Body) != len(got.Body) {
			t.Fatalf("kind %d: unexpected content, length or capacity: %v", want.Kind, err)
		}
		if got.Kind != Data {
			retained = append(retained, got)
		}
	}
	if !reflect.DeepEqual(retained, records[1:4]) {
		t.Fatal("queued UDP packet or OPEN overwritten by later records")
	}
	if len(d.data) > MaxData {
		t.Fatal("decoder grew beyond record limit")
	}
}

func TestDecoderValidationBeforeAllocation(t *testing.T) {
	var d Decoder
	var wire bytes.Buffer
	if err := Write(&wire, Record{Kind: Data, ID: 2, Epoch: 1, Body: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	be.PutUint16(wire.Bytes()[2:], MaxData+1)
	if _, err := d.Read(&wire); !errors.Is(err, ErrFrame) || wire.Len() != 1 || d.data != nil {
		t.Fatalf("oversized DATA: err=%v remaining=%d allocated=%d", err, wire.Len(), len(d.data))
	}
	wire.Reset()
	c := Codec{Extensions: true}
	if err := c.Write(&wire, Record{Kind: Optional, Epoch: 1, Body: []byte("ok")}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read(bytes.NewReader(wire.Bytes())); !errors.Is(err, ErrFrame) {
		t.Fatal("strict decoder accepted optional frame")
	}
	d.Codec = c
	if r, err := d.Read(&wire); err != nil || r.Body != nil || r.Kind != Optional || wire.Len() != 0 || d.data != nil {
		t.Fatal("could not skip optional frame")
	}
	if err := Write(&wire, Record{Kind: Data, ID: 2, Epoch: 1, Body: []byte("xy")}); err != nil {
		t.Fatal(err)
	}
	wire.Truncate(Header + 1)
	if r, err := d.Read(&wire); !errors.Is(err, io.ErrUnexpectedEOF) || r.Body != nil {
		t.Fatal("exposed partial DATA", err)
	}
}

func TestEncoderSnapshotAndBound(t *testing.T) {
	var enc Encoder
	var wire, want bytes.Buffer
	ack := Record{Kind: Ack, ID: 3, Epoch: 1, Pos: 23}
	for i := 0; i < 7; i++ {
		if !enc.Queue(ack) {
			t.Fatalf("queued %d controls", i)
		}
		if err := Write(&want, ack); err != nil {
			t.Fatal(err)
		}
	}
	if enc.Queue(ack) || enc.Queue(Record{Kind: Window, ID: 2, Epoch: 1}) {
		t.Fatal("invalid or unbounded queue")
	}
	body := bytes.Repeat([]byte{77}, MaxData)
	data := Record{Kind: Data, ID: 2, Epoch: 1, Body: body}
	if err := Write(&want, data); err != nil {
		t.Fatal(err)
	}
	data.Body = enc.DataBuffer(len(body))
	copy(data.Body, body)
	clear(body)
	if enc.Queue(data) {
		t.Fatal("queued DATA")
	}
	if err := enc.Write(&wire, data); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire.Bytes(), want.Bytes()) {
		t.Fatal("queued ACKs or DATA snapshot changed")
	}
	if len(enc.wire) > MaxData+controlBatch || enc.DataBuffer(MaxData+1) != nil || enc.DataBuffer(-1) != nil {
		t.Fatal("encoder grew beyond record limit")
	}
	bad := Record{Kind: Window, ID: 2, Epoch: 1}
	if enc.Queue(bad) || !errors.Is(enc.Write(&wire, bad), ErrFrame) {
		t.Fatal("invalid WINDOW accepted")
	}
}

type shortSink struct{ calls int }

func (w *shortSink) Write(b []byte) (int, error) {
	w.calls++
	return len(b) - 1, nil
}

func TestEncoderShortWrite(t *testing.T) {
	for _, n := range []int{0, 10, MaxData} {
		var enc Encoder
		var dst shortSink
		if !enc.Queue(Record{Kind: Ack, Epoch: 1, ID: 1}) {
			t.Fatal("missed ACK")
		}
		var err error
		if n == 0 {
			err = enc.Flush(&dst)
		} else {
			err = enc.Write(&dst, Record{Kind: Data, Epoch: 1, ID: 3, Body: make([]byte, n)})
		}
		if !errors.Is(err, io.ErrShortWrite) || dst.calls != 1 {
			t.Fatalf("n=%d: err=%v writes=%d", n, err, dst.calls)
		}
	}
}

// Decode successive records using both ownership models. The same bytes must
// be consumed and emitted even when a short body follows a large one.
func FuzzStreamCodec(f *testing.F) {
	var seed bytes.Buffer
	for _, r := range []Record{
		{Kind: Ack, Epoch: 1, ID: 2, Pos: 123},
		{Kind: Window, Epoch: 1, ID: 2, Pos: 1234},
		{Kind: Data, Epoch: 1, ID: 2, Body: []byte("first")},
		{Kind: Data, Epoch: 1, ID: 2, Body: []byte("x"), Pos: 5},
		{Kind: Packet, Epoch: 1, ID: 3, Pos: 1, Body: []byte("packet")},
		{Kind: Pong, Epoch: 1, Pos: 456},
	} {
		if err := Write(&seed, r); err != nil {
			f.Fatal(err)
		}
	}
	f.Add(seed.Bytes())
	f.Add(seed.Bytes()[:Header+3])
	f.Fuzz(func(t *testing.T, data []byte) {
		owned, reused := bytes.NewReader(data), bytes.NewReader(data)
		var dec Decoder
		var enc Encoder
		var got bytes.Buffer
		n := 0
		for i := 0; i < 32; i++ {
			a, aerr := Read(owned)
			b, berr := dec.Read(reused)
			if aerr != berr || owned.Len() != reused.Len() || !reflect.DeepEqual(a, b) {
				t.Fatal("inconsistent read")
			}
			if aerr != nil {
				break
			}
			n = len(data) - owned.Len()
			if enc.Queue(b) {
				continue
			}
			if b.Kind == Data {
				b.Body = enc.DataBuffer(len(a.Body))
				copy(b.Body, a.Body)
			}
			if err := enc.Write(&got, b); err != nil {
				t.Fatal(err)
			}
		}
		if err := enc.Flush(&got); err != nil || !bytes.Equal(got.Bytes(), data[:n]) {
			t.Fatal("inconsistent write")
		}
	})
}
