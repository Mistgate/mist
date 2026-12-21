package session

import (
	"testing"

	"github.com/mistgate/mist/frame"
)

func scheduledStream(s *state, network string) *Stream {
	id := uint32(len(s.order) + 1)
	st := s.create(id, network, "echo.test:443", nil)
	st.openSent, st.opened = true, true
	return st
}

func TestF5ShortPriorityIsBounded(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	l := newLink(nil, 1)
	s.link = l
	a := scheduledStream(s, "tcp")
	for range 6 {
		bulk := scheduledStream(s, "tcp")
		if _, err := bulk.Write(make([]byte, Window)); err != nil {
			t.Fatal(err)
		}
	}
	b := scheduledStream(s, "tcp")
	for i, priority := range []*Stream{a, b, a, b} {
		for _, small := range []*Stream{a, b} {
			if _, err := small.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
		r, _ := s.next(l)
		if r.Kind != frame.Data || r.ID != priority.id {
			t.Fatalf("priority %d: %+v", i, r)
		}
		cursor := s.rr
		for range 3 {
			r, _ = s.next(l)
			if r.Kind != frame.Data || s.rr == cursor {
				t.Fatal("normal round-robin turn was skipped")
			}
			cursor = s.rr
		}
	}
	for _, id := range s.order[1:7] {
		if s.streams[id].sentHigh == 0 {
			t.Fatal("starved TCP stream", id)
		}
	}
}

func TestSchedulerProbeAndPacketAheadOfBulk(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	l := newLink(nil, 1)
	l.settings, l.window = true, true
	l.params = localSettings(DefaultMaxStreams, true, true)
	if !s.attach(l, true) {
		t.Fatal("attach")
	}
	chunk := make([]byte, s.params.base())
	for range DefaultMaxStreams - 1 {
		if _, err := scheduledStream(s, "tcp").Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	udp := scheduledStream(s, "udp")
	if _, err := udp.Write([]byte("now")); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: 2}); err != nil {
		t.Fatal(err)
	}
	l.ping = 3
	if _, ok := s.next(newLink(nil, 0)); ok {
		t.Fatal("stale writer got work")
	}
	if r, _ := s.next(l); r.Kind != frame.Ping || r.Pos != 3 {
		t.Fatalf("local probe was delayed by %v", r.Kind)
	}
	if r, _ := s.next(l); r.Kind != frame.Pong || r.Pos != 2 {
		t.Fatalf("peer probe was delayed by %v", r.Kind)
	}
	if r, _ := s.next(l); r.Kind != frame.Packet || r.ID != udp.id || string(r.Body) != "now" {
		t.Fatalf("packet was delayed by %v", r.Kind)
	}
	if r, _ := s.next(l); r.Kind != frame.Data || len(r.Body) != pathPayload {
		t.Fatalf("bulk turn: kind %v length %d", r.Kind, len(r.Body))
	}
}

func TestSchedulerProgressDuringContinuousRepliesAndPackets(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	l := newLink(nil, 1)
	s.link = l
	bulk := scheduledStream(s, "tcp")
	if _, err := bulk.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	ack := scheduledStream(s, "tcp")
	ack.wantAck, ack.consumed = true, 1
	peers := []*Stream{scheduledStream(s, "udp"), scheduledStream(s, "udp")}
	for _, st := range peers {
		if _, err := st.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	// Keep both priority lanes busy. With two ordinary streams each
	// must get a turn within two full control and datagram cycles.
	const bound = 2 * (controlBurst + 1) * (packetBurst + 1)
	var packets, replies int
	var gotAck, gotData bool
	for range bound {
		if len(l.pending) == 0 {
			if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: uint64(replies + 1)}); err != nil {
				t.Fatal(err)
			}
		}
		r, _ := s.next(l)
		switch r.Kind {
		case frame.Pong:
			replies++
			if r.Pos != uint64(replies) {
				t.Fatalf("reply order %d", r.Pos)
			}
		case frame.Packet:
			st := peers[packets%2]
			if r.ID != st.id || r.Pos != uint64(packets/2+1) {
				t.Fatalf("UDP order %d: %+v", packets, r)
			}
			packets++
			if _, err := st.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
		case frame.Ack:
			gotAck = r.ID == ack.id && r.Pos == 1
		case frame.Data:
			gotData = r.ID == bulk.id && string(r.Body) == "data"
		default:
			t.Fatalf("unexpected %v", r.Kind)
		}
	}
	if !gotAck || !gotData || packets < 2 || replies == 0 {
		t.Fatalf("starvation after %d turns: ACK=%t DATA=%t packets=%d replies=%d", bound, gotAck, gotData, packets, replies)
	}
}

func TestSchedulerOpeningAndClosing(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	l := newLink(nil, 1)
	s.link = l
	// Prepare new OPENs while replies are already queued.
	for i := 1; i <= 6; i++ {
		st := scheduledStream(s, "udp")
		st.openSent, st.opened = false, false
		if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: uint64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 6; i++ {
		if r, _ := s.next(l); r.Kind != frame.Pong || r.Pos != uint64(i) {
			t.Fatalf("PONG %d: %+v", i, r)
		}
		if r, _ := s.next(l); r.Kind != frame.Open || r.ID != uint32(i) {
			t.Fatalf("OPEN %d: %+v", i, r)
		}
	}
	st := s.streams[1]
	st.opened = true
	if _, err := st.Write([]byte("stale")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if r, _ := s.next(l); r.Kind != frame.Reset || r.ID != st.id {
		t.Fatalf("closed UDP stream: %+v", r)
	}
	tcp := scheduledStream(s, "tcp")
	tcp.wantAck, tcp.consumed = true, 42
	l.ping = 9
	s.closing = true
	if r, _ := s.next(l); r.Kind != frame.Ack || r.Pos != 42 {
		t.Fatalf("final ACK: %+v", r)
	}
	if r, _ := s.next(l); r.Kind != frame.Bye {
		t.Fatalf("BYE: %+v", r)
	}
}
