package frame

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestVector(t *testing.T) {
	b := new(bytes.Buffer)
	if err := Write(b, Record{Data, 2, 42, 7, []byte("abc")}); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(b.Bytes()); got != "01070003000000070000000000000002000000000000002a616263" {
		t.Fatal(got)
	}
	r, e := Read(b)
	if e != nil || r.Epoch != 2 || r.Pos != 42 || r.ID != 7 || string(r.Body) != "abc" {
		t.Fatal(r, e)
	}
	for _, a := range []string{"example.org:443", "[::1]:80", "127.0.0.1:53"} {
		b, e := Target("tcp", a)
		if e != nil {
			t.Fatal(e)
		}
		if _, got, e := ParseTarget(b); e != nil || got != a {
			t.Fatal(got, e)
		}
	}
	for _, a := range []string{"a:0", "x\n:80", "::1:80", "[::1%scope]:80", ":443", "a:00443", "a.:99999", "-a:23"} {
		if _, e := Target("udp", a); e == nil {
			t.Fatal(a)
		}
	}
	h := make([]byte, Header)
	h[0] = 1
	h[1] = byte(Ack)
	h[3] = 1
	h[7] = 1
	h[15] = 1
	if _, e := Read(bytes.NewReader(h)); !errors.Is(e, ErrFrame) {
		t.Fatal(e)
	}
}
func FuzzRead(f *testing.F) {
	b, _ := hex.DecodeString("01070003000000070000000000000002000000000000002a616263")
	f.Add(b)
	f.Fuzz(func(t *testing.T, data []byte) {
		r, e := Read(bytes.NewReader(data))
		if e != nil {
			return
		}
		buf := new(bytes.Buffer)
		if e = Write(buf, r); e != nil || !bytes.HasPrefix(data, buf.Bytes()) {
			t.Fatal("round trip")
		}
		if r.Kind == Open {
			_, _, _ = ParseTarget(r.Body)
		}
	})
}
