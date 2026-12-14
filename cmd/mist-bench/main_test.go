package main

import (
	"bytes"
	"testing"
)

func TestControlAndOutage(t *testing.T) {
	body := bytes.Repeat([]byte{0x5a, 0xe1, 0xc0, 0x04}, 64<<10)
	for _, h2 := range []bool{false, true} {
		for _, cut := range []bool{false, true} {
			r := run(t.Context(), body, 1, 20, cut, h2)
			if r.Error != "" || r.Bytes != len(body) || r.OriginOpens != 1 ||
				cut && (r.Epoch != 2 || r.Next16KiBMS <= 0) ||
				!cut && (r.Epoch != 1 || r.Mbps <= 0) {
				t.Fatalf("inconsistent benchmark: %+v", r)
			}
		}
	}
}
