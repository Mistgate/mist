package session

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
)

func queueSnapshot(q *byteQueue) []byte {
	out := make([]byte, q.Len())
	q.copyAt(out, 0)
	return out
}

func TestF5SegmentedReplay(t *testing.T) {
	rng := rand.New(rand.NewPCG(1234, 5678))
	var q byteQueue
	defer q.Reset()
	var want []byte
	tmp := make([]byte, frame.MaxData)
	for turn := range 4000 {
		n := min(1+rng.IntN(2*pageSize), MaxWindow-len(want))
		if turn%17 == 0 {
			n = min(17, n)
		}
		chunk := bytes.Repeat([]byte{byte(turn)}, n)
		q.Write(chunk)
		want = append(want, chunk...)
		if q.Len() != len(want) {
			t.Fatal(turn, "length")
		}
		offset := rng.IntN(len(want) + 1)
		dst := tmp[:min(len(want)-offset, len(tmp))]
		q.copyAt(dst, offset)
		if !bytes.Equal(dst, want[offset:offset+len(dst)]) {
			t.Fatal(turn, "replay mismatch")
		}
		drain := min(len(want), rng.IntN(2*pageSize))
		if turn%31 == 0 {
			drain = len(want)
		}
		if drain <= len(tmp) && drain > 0 {
			n, err := q.Read(tmp[:drain])
			if err != nil || n != drain || !bytes.Equal(tmp[:n], want[:drain]) {
				t.Fatal(turn, "read mismatch")
			}
		} else {
			q.discard(drain)
		}
		want = want[drain:]
		if q.Len() == 0 && len(q.blocks) > 0 {
			t.Fatal("empty queue retained payload pages")
		}
	}
	if !bytes.Equal(queueSnapshot(&q), want) {
		t.Fatal("wrong tail")
	}
}

func TestStreamFaults(t *testing.T) {
	for name, bad := range map[string]frame.Record{
		"future ACK":      {Kind: frame.Ack, Pos: 2},
		"regressive ACK":  {Kind: frame.Ack},
		"gap":             {Kind: frame.Data, Pos: 1, Body: []byte("x")},
		"wrong FIN":       {Kind: frame.Fin, Pos: 1},
		"oversized grant": {Kind: frame.Window, Pos: MaxWindow + 2},
		"wrong protocol":  {Kind: frame.Packet, Pos: 1, Body: []byte("u")},
	} {
		t.Run(name, func(t *testing.T) {
			s, st := flowFixture(t, true)
			defer s.cancel()
			st.base, st.cursor, st.sentHigh = 1, 1, 1
			other := scheduledStream(s, "tcp")
			bad.ID, bad.Epoch = st.id, 1
			l := s.link
			if err := s.apply(l, bad); err != nil || st.reset != frame.Protocol || !errors.Is(st.err, frame.ErrFrame) {
				t.Fatalf("err=%v reset=%d", err, st.reset)
			}
			reset, _ := s.next(l)
			if reset.ID != st.id || reset.Kind != frame.Reset || reset.Pos != frame.Protocol {
				t.Fatal(reset)
			}
			// A repeated bad record cannot enqueue extra resets.
			if err := s.apply(l, bad); err != nil {
				t.Fatal(err)
			}
			if r, _ := s.next(l); r.Kind != 0 {
				t.Fatal("duplicate response", r)
			}
			if err := s.apply(l, frame.Record{Kind: frame.Data, ID: other.id, Epoch: 1, Body: []byte("ok")}); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 2)
			if _, err := io.ReadFull(other, b); err != nil || string(b) != "ok" {
				t.Fatal("neighbor affected", err)
			}
			if err := s.apply(l, frame.Record{Kind: frame.Closed, Epoch: 1, ID: st.id}); err != nil || len(s.streams) != 1 || s.streams[other.id] != other {
				t.Fatal("slot not released", err)
			}
			if err := s.apply(l, frame.Record{Kind: frame.Data, ID: other.id, Epoch: 2, Body: b}); !errors.Is(err, frame.ErrFrame) {
				t.Fatal("wrong epoch was ignored")
			}
		})
	}
}

func TestF5ExpiryAtBothEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newState(t.Context())
		defer s.cancel()
		l := newLink(nil, 1)
		s.link = l
		st := scheduledStream(s, "udp")
		exchange := func(seq uint64, p []byte) {
			t.Helper()
			if _, err := st.Write(p); err != nil {
				t.Fatal(err)
			}
			if err := s.apply(l, frame.Record{Kind: frame.Packet, ID: st.id, Epoch: 1, Pos: seq, Body: p}); err != nil {
				t.Fatal(err)
			}
		}
		for i := range packetSlots {
			exchange(uint64(i+1), []byte("old"))
		}
		time.Sleep(packetLifetime)
		exchange(packetSlots+1, []byte("new"))
		if s.drops != 2*packetSlots {
			t.Fatalf("drops=%d", s.drops)
		}
		r, _ := s.next(l)
		if r.Kind != frame.Packet || string(r.Body) != "new" {
			t.Fatal("stale send", r)
		}
		var b [4]byte
		if n, err := st.Read(b[:]); err != nil || string(b[:n]) != "new" {
			t.Fatal("stale receive", err)
		}
		exchange(packetSlots+2, []byte("old"))
		time.Sleep(packetLifetime)
		if r, _ := s.next(l); r.Kind != 0 {
			t.Fatal("dequeued expired packet")
		}
		st.SetReadDeadline(time.Now().Add(time.Millisecond))
		if n, err := st.Read(b[:]); n != 0 || err == nil || s.drops != 2*packetSlots+2 {
			t.Fatal("expired receive without later packets", err, s.drops)
		}
	})
}

func TestF5FlushSingleAck(t *testing.T) {
	s, st := flowFixture(t, true)
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	l := s.link
	l.ReadWriteCloser = local
	st.wantAck, st.consumed = true, 17
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); s.writeLoop(l, stop) }()
	defer func() { s.cancel(); close(stop); remote.Close(); <-done }()
	remote.SetReadDeadline(time.Now().Add(time.Second))
	r, err := frame.Read(remote)
	if err != nil || r.Kind != frame.Ack || r.Pos != 17 {
		t.Fatal(r, err)
	}
}

func TestF5ResetSurvivesResume(t *testing.T) {
	s, st := flowFixture(t, true)
	defer s.cancel()
	s.exit = NewServer(ServerConfig{})
	defer s.exit.Close()
	s.epoch = 1
	other := scheduledStream(s, "tcp")
	first := s.link
	// No network I/O is needed in this state-machine test.
	first.ReadWriteCloser = emptyPath{}
	if err := s.apply(first, frame.Record{Epoch: 1, Kind: frame.Fin, ID: st.id, Pos: 17}); err != nil {
		t.Fatal(err)
	}
	reset, _ := s.next(first)
	if reset.Kind != frame.Reset || reset.ID != st.id || reset.Pos != frame.Protocol {
		t.Fatal(reset)
	}
	// Lose RESET and install the new path. Old frames cannot release a slot.
	second := newLink(nil, 2)
	if !s.attach(second, false) {
		t.Fatal("attach")
	}
	if e := s.apply(first, frame.Record{Epoch: 1, Kind: frame.Closed, ID: st.id}); !errors.Is(e, net.ErrClosed) {
		t.Fatal("late CLOSED", e)
	}
	replayed := false
	for range 3 {
		r, _ := s.next(second)
		if r.Kind == frame.Reset && r.ID == st.id && r.Pos == frame.Protocol {
			replayed = true
		}
	}
	if !replayed {
		t.Fatal("missing RESET replay")
	}
	if err := s.apply(second, frame.Record{Epoch: 2, Kind: frame.Closed, ID: st.id}); err != nil {
		t.Fatal(err)
	}
	if len(s.streams) != 1 || s.streams[other.id] != other {
		t.Fatal("wrong slot reclaimed")
	}
	if _, err := other.Write([]byte("next")); err != nil {
		t.Fatal(err)
	}
	r, _ := s.next(second)
	if r.Kind != frame.Data || r.ID != other.id || string(r.Body) != "next" {
		t.Fatal(r)
	}
}

type emptyPath struct{ io.ReadWriteCloser }

func (emptyPath) Close() error { return nil }
