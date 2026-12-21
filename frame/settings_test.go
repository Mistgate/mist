package frame

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestSettingsFraming(t *testing.T) {
	hs := Codec{Settings: true}
	ext := Codec{Extensions: true}
	for _, kind := range []Kind{Start, Resume, Welcome} {
		base := 32
		if kind == Welcome {
			base = 0
		}
		r := Record{Epoch: 1, Kind: kind, Body: make([]byte, base+MaxSettings)}
		var b bytes.Buffer
		if err := hs.Write(&b, r); err != nil {
			t.Fatal(err)
		}
		for _, strict := range []Codec{{}, ext} {
			reader := bytes.NewReader(b.Bytes())
			if _, err := strict.Read(reader); !errors.Is(err, ErrFrame) || reader.Len() != len(r.Body) {
				t.Fatalf("kind %d: unexpected body read by strict decoder", kind)
			}
			if err := strict.Write(io.Discard, r); !errors.Is(err, ErrFrame) {
				t.Fatal("strict write")
			}
		}
		if got, err := hs.Read(bytes.NewReader(b.Bytes())); err != nil || len(got.Body) != len(r.Body) {
			t.Fatalf("kind %d: at limit: %v", kind, err)
		}
		be.PutUint16(b.Bytes()[2:], uint16(len(r.Body)+1))
		if _, err := hs.Read(&b); !errors.Is(err, ErrFrame) || b.Len() != len(r.Body) {
			t.Fatal("oversized settings body read")
		}
	}
}

func TestOptionalRecords(t *testing.T) {
	c := Codec{Extensions: true}
	for _, k := range []Kind{Optional, 0xff} {
		var b bytes.Buffer
		r := Record{Kind: k, Epoch: 9, ID: 12, Pos: 11, Body: make([]byte, MaxData)}
		if err := c.Write(&b, r); err != nil {
			t.Fatal(err)
		}
		for _, strict := range []Codec{{}, {Settings: true}} {
			if _, err := strict.Read(bytes.NewReader(b.Bytes())); !errors.Is(err, ErrFrame) {
				t.Fatal("legacy extension")
			}
		}
		if _, err := c.Read(bytes.NewReader(b.Bytes()[:Header+7])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("truncated extension")
		}
		if err := Write(&b, Record{Kind: Ping, Epoch: 9}); err != nil {
			t.Fatal(err)
		}
		if got, err := c.Read(&b); err != nil || got.Epoch != 9 || got.Kind != k || got.Body != nil {
			t.Fatal("skip extension")
		}
		if got, err := c.Read(&b); err != nil || got.Kind != Ping {
			t.Fatal("lost framing")
		}
	}
	if err := c.Write(io.Discard, Record{Kind: 0x7f, Epoch: 1}); !errors.Is(err, ErrFrame) {
		t.Fatal("accepted unknown required kind")
	}
}
