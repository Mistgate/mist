// Package limit provides bounded token buckets for Mist admission.
package limit

import (
	"container/list"
	"sync"
	"time"
)

// Table shares a rate across requests with the same key. At capacity a
// new key must wait until the least recently used bucket has refilled.
// No background worker and no reset on reconnect or session teardown.
type Table[K comparable] struct {
	mu          sync.Mutex
	entries     map[K]*list.Element
	queue       list.List
	rate, burst float64
	capacity    int
}

type bucket[K comparable] struct {
	key     K
	updated time.Time
	tokens  float64
}

func New[K comparable](rate, burst, capacity int) *Table[K] {
	return &Table[K]{entries: make(map[K]*list.Element), rate: float64(rate), burst: float64(burst), capacity: capacity}
}

func (t *Table[K]) Allow(key K) bool {
	return t.AllowN(key, 1)
}

// AllowN charges a bounded batch atomically. A denied batch spends no tokens.
func (t *Table[K]) AllowN(key K, n int) bool {
	if n <= 0 || float64(n) > t.burst {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	el := t.entries[key]
	if el == nil {
		if len(t.entries) >= t.capacity {
			old := t.queue.Front()
			if old == nil {
				return false
			}
			b := old.Value.(*bucket[K])
			if b.tokens+now.Sub(b.updated).Seconds()*t.rate < t.burst {
				return false
			}
			delete(t.entries, b.key)
			t.queue.Remove(old)
		}
		el = t.queue.PushBack(&bucket[K]{key: key, updated: now, tokens: t.burst})
		t.entries[key] = el
	} else {
		t.queue.MoveToBack(el)
	}
	b := el.Value.(*bucket[K])
	b.tokens = min(t.burst, b.tokens+now.Sub(b.updated).Seconds()*t.rate)
	b.updated = now
	if b.tokens < float64(n) {
		return false
	}
	b.tokens -= float64(n)
	return true
}
