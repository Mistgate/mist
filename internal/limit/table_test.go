package limit

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestTableAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tab := New[string](2, 3, 2)
		var wg sync.WaitGroup
		var hits atomic.Int32
		for range 64 {
			wg.Go(func() {
				if tab.Allow("a") {
					hits.Add(1)
				}
			})
		}
		wg.Wait()
		if hits.Load() != 3 || !tab.Allow("b") || tab.Allow("c") {
			t.Fatal("burst/isolation")
		}
		time.Sleep(499 * time.Millisecond)
		if tab.Allow("a") {
			t.Fatal("early credit")
		}
		time.Sleep(time.Millisecond)
		if !tab.Allow("a") || tab.Allow("a") {
			t.Fatal("fractional credit lost")
		}
		if !tab.Allow("c") || tab.Allow("a") || len(tab.entries) != 2 {
			t.Fatal("eviction must retain exhausted budget")
		}
	})
}
