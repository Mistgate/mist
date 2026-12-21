package session

import (
	"errors"
	"testing"

	"github.com/mistgate/mist/frame"
)

func TestPendingQueueDrains(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	l := newLink(nil, 1)
	s.link = l
	const limit = 2*StreamLimit + 4
	for round := range 3 {
		for i := range limit {
			err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: uint64(i + 1)})
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: limit + 1}); !errors.Is(err, frame.ErrFrame) {
			t.Fatalf("queue limit: %v", err)
		}
		for i := range limit {
			if r, ok := s.next(l); !ok || r.Kind != frame.Pong || r.Pos != uint64(i+1) {
				t.Fatalf("round %d response %d: %+v", round, i, r)
			}
		}
		if l.pending != nil {
			t.Fatal("empty control queue retained its backing array")
		}
	}
}
