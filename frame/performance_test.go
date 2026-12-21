package frame

import (
	"bytes"
	"io"
	"testing"
)

// In the legacy send path the scheduler snapshots DATA before releasing
// the session lock. Include that copy so both writers measure the same work.
func BenchmarkFraming(b *testing.B) {
	for _, tc := range []struct {
		name   string
		record Record
	}{
		{"ACK", Record{Kind: Ack, Epoch: 1, ID: 1, Pos: 1234}},
		{"1KiB", Record{Kind: Data, Epoch: 1, ID: 1, Body: bytes.Repeat([]byte{7}, 1024)}},
		{"16KiB", Record{Kind: Data, Epoch: 1, ID: 1, Body: bytes.Repeat([]byte{7}, MaxData)}},
	} {
		r := tc.record
		var wire bytes.Buffer
		if err := Write(&wire, r); err != nil {
			b.Fatal(err)
		}
		b.Run(tc.name+"/SendOwned", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				x := r
				if x.Kind == Data {
					x.Body = bytes.Clone(r.Body)
				}
				if err := Write(io.Discard, x); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/ReadOwned", func(b *testing.B) {
			var in bytes.Reader
			b.ReportAllocs()
			for b.Loop() {
				in.Reset(wire.Bytes())
				x, err := Read(&in)
				if err != nil || len(x.Body) != len(r.Body) {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/SendReused", func(b *testing.B) {
			var enc Encoder
			b.ReportAllocs()
			for b.Loop() {
				x := r
				if x.Kind == Data {
					x.Body = enc.DataBuffer(len(r.Body))
					copy(x.Body, r.Body)
				}
				if enc.Queue(x) {
					if err := enc.Flush(io.Discard); err != nil {
						b.Fatal(err)
					}
				} else if err := enc.Write(io.Discard, x); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/ReadReused", func(b *testing.B) {
			var in bytes.Reader
			var dec Decoder
			b.ReportAllocs()
			for b.Loop() {
				in.Reset(wire.Bytes())
				x, err := dec.Read(&in)
				if err != nil || len(x.Body) != len(r.Body) {
					b.Fatal(err)
				}
			}
		})
	}
}
