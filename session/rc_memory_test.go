package session

import (
	"bytes"
	"fmt"
	"testing"
)

func TestRCPageCacheBound(t *testing.T) {
	var c pageCache
	if len(c.free)*pageSize > 4<<20 {
		t.Fatal("idle pages exceed the per-cache budget")
	}
	want := make([]*bytePage, cachedPages)
	for i := range want {
		want[i] = new(bytePage)
		c.push(want[i])
	}
	c.push(new(bytePage))
	if c.n != len(want) {
		t.Fatal("overflow replaced a cached page or exceeded the limit")
	}
	for i := len(want) - 1; i >= 0; i-- {
		if c.pop() != want[i] || c.free[i] != nil {
			t.Fatalf("invalid ownership after pop at %d", i)
		}
	}
	if c.pop() != nil || c.n != 0 {
		t.Fatal("empty cache returned a page")
	}
}

func TestRCConcurrentPageReuse(t *testing.T) {
	// Never rely on sync.Pool returning a specific object. Exercise the
	// same queue ownership transitions concurrently with distinct payloads.
	for worker := range 8 {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			var q byteQueue
			defer q.Reset()
			for i := range 16 {
				want := bytes.Repeat([]byte{byte(worker + 1), byte(i)}, pageSize+53)
				q.Write(want[:smallLimit])
				q.Write(want[smallLimit:])
				q.discard(pageSize + 17)
				if !bytes.Equal(queueSnapshot(&q), want[pageSize+17:]) {
					t.Fatalf("corrupted replay after discard at step %d", i)
				}
				if i%2 == 0 {
					q.Reset()
				} else {
					q.discard(q.Len())
				}
				if q.Len() != 0 || len(q.blocks) != 0 {
					t.Fatalf("drained queue holds pages at step %d", i)
				}
			}
		})
	}
}
