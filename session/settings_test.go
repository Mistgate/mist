package session

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mistgate/mist/frame"
)

func TestSettingsVector(t *testing.T) {
	// versions [0xaaaa,1], initial 32 KiB, maximum 2 MiB, 64 streams,
	// WINDOW and a reserved three-byte field between known settings.
	vector, err := hex.DecodeString("00010004aaaa000100020004000080000021000311223300030004002000000004000200400005000400000001")
	if err != nil {
		t.Fatal(err)
	}
	want := localSettings(0, true, true)
	got, err := parseSettings(vector, false)
	if err != nil || got != want {
		t.Fatalf("offer = %+v, %v", got, err)
	}
	if _, err := parseSettings(vector, true); !errors.Is(err, frame.ErrFrame) {
		t.Fatal("multiple selected versions")
	}
	for name, b := range map[string][]byte{
		"empty":          nil,
		"unsupported":    append([]byte{0, 1, 0, 2, 0, 2}, vector[8:]...),
		"odd version":    append([]byte{0, 1, 0, 3, 0, 1, 0}, vector[8:]...),
		"duplicate":      append(bytes.Clone(vector), vector[:8]...),
		"missing":        vector[8:],
		"bad length":     append(bytes.Clone(vector), 0, 99, 0xff, 0xff),
		"partial header": append(bytes.Clone(vector), 0, 7),
		"partial value":  vector[:len(vector)-1],
		"oversized":      append(bytes.Clone(vector), make([]byte, frame.MaxSettings)...),
	} {
		if _, err := parseSettings(b, false); !errors.Is(err, frame.ErrFrame) {
			t.Errorf("accepted %s", name)
		}
	}
	if got, err := parseSettings(want.appendTo(nil), true); err != nil || got != want {
		t.Fatalf("selection = %+v, %v", got, err)
	}
}

func TestSettingsChoice(t *testing.T) {
	offer := localSettings(31, true, true)
	if localSettings(400, true, true).limit() != 256 || localSettings(0, true, true).limit() != 64 || localSettings(400, false, true).limit() != 16 ||
		localSettings(3, false, true).limit() != 3 {
		t.Fatal("local cap")
	}
	l := newLink(nil, 1)
	l.settings, l.window = true, true
	reduced := localSettings(7, true, true)
	if err := l.confirmSettings(offer, reduced.appendTo(nil), true); err != nil || !l.window || l.params != reduced {
		t.Fatalf("valid reduction: %v", err)
	}
	if err := l.confirmSettings(offer, reduced.appendTo(nil), false); !errors.Is(err, frame.ErrFrame) {
		t.Fatal("changed limit at resume")
	}
	if err := l.confirmSettings(offer, nil, true); !errors.Is(err, frame.ErrFrame) {
		t.Fatal("unannounced downgrade")
	}
	for _, mutate := range []func(*settings){
		func(p *settings) { p.initial++ }, func(p *settings) { p.initial = 1 },
		func(p *settings) { p.maximum++ }, func(p *settings) { p.maximum = p.initial - 1 },
		func(p *settings) { p.caps |= 8 }, func(p *settings) { p.caps = 0 },
		func(p *settings) { p.streams++ }, func(p *settings) { p.streams = 0 },
	} {
		p := offer
		mutate(&p)
		if err := l.confirmSettings(offer, p.appendTo(nil), true); !errors.Is(err, frame.ErrFrame) {
			t.Errorf("invalid selection %+v", p)
		}
	}
	limited := localSettings(5, true, false)
	if err := l.confirmSettings(offer, limited.appendTo(nil), true); err != nil || l.window || l.params.ceiling() != baseWindow {
		t.Fatal("declining WINDOW did not enforce fixed credit")
	}
}

type settingsConn struct{ net.Conn }

func (settingsConn) MistSettings() bool { return true }
func (settingsConn) MistWindow() bool   { return true }

func TestSettingsResumeCannotDisplaceOwner(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	exit := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) { return nil, ErrRefused }})
	defer exit.Close()
	hs := frame.Codec{Settings: true}
	handshake := func(kind frame.Kind, epoch uint64, p settings, want frame.Kind) net.Conn {
		t.Helper()
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close() })
		a.SetDeadline(time.Now().Add(4 * time.Second))
		go exit.Serve(ctx, "test", settingsConn{b})
		if err := hs.Write(a, frame.Record{Kind: kind, Epoch: epoch, Body: p.appendTo(make([]byte, 32))}); err != nil {
			t.Fatal(err)
		}
		if got, err := hs.Read(a); err != nil || got.Kind != want || got.Epoch != epoch {
			t.Fatalf("reply = %+v, %v", got, err)
		}
		return a
	}
	p := localSettings(48, true, true)
	a := handshake(frame.Start, 1, p, frame.Welcome)
	handshake(frame.Resume, 2, localSettings(16, true, true), frame.Reject)
	handshake(frame.Resume, 3, settings{}, frame.Reject)
	if err := frame.Write(a, frame.Record{Kind: frame.Ping, Epoch: 1, Pos: 10}); err != nil {
		t.Fatal(err)
	}
	if got, err := frame.Read(a); err != nil || got.Kind != frame.Pong || got.Pos != 10 {
		t.Fatalf("original path: %+v %v", got, err)
	}
	handshake(frame.Resume, 4, p, frame.Welcome)
}

func TestSettingsMixedResume(t *testing.T) {
	for _, newer := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		exit := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) { return nil, ErrRefused }})
		path := func(name string, tlv bool) Path {
			return Path{Name: name, Open: func(c context.Context) (io.ReadWriteCloser, error) {
				a, b := net.Pipe()
				if tlv {
					a, b = settingsConn{a}, settingsConn{b}
				}
				go exit.Serve(c, "test", b)
				return a, nil
			}}
		}
		c, err := Connect(ctx, []Path{path("A", newer), path("B", !newer), path("C", true)})
		if err != nil {
			cancel()
			exit.Close()
			t.Fatal(err)
		}
		c.st.mu.Lock()
		l := c.st.link
		c.st.mu.Unlock()
		l.Close()
		want, limit := "B", StreamLimit
		if newer {
			want, limit = "C", DefaultMaxStreams
		}
		until(t, "compatible resume to "+want, func() bool {
			stats := c.Stats()
			return stats.Connected && stats.Path == want && stats.Negotiated == newer && stats.StreamLimit == limit
		})
		c.Close()
		exit.Close()
		cancel()
	}
}

func TestSettingsResourceLimits(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	l := newLink(nil, 1)
	l.window, l.rtt, l.params = true, time.Second, localSettings(0, true, true)
	if !s.attach(l, true) {
		t.Fatal("attach")
	}
	for i := 1; i <= DefaultMaxStreams; i++ {
		st := s.create(uint32(i), "tcp", "test:80", nil)
		if st.sendAllowance() != baseWindow {
			t.Fatal("initial allowance")
		}
	}
	if s.room(true) != WindowGrowthBudget || s.room(false) != WindowGrowthBudget {
		t.Fatal("idle neighbors spent shared credit")
	}
	grow := func(st *Stream) { st.beginSample(); st.consumedBytes(st.flow.rxSize) }
	for range 8 {
		grow(s.streams[64])
	}
	if s.streams[64].flow.rxSize != MaxWindow {
		t.Fatal("idle streams stalled busy reader")
	}
	for _, st := range s.streams {
		grow(st)
		if err := st.acceptGrant(uint64(st.flow.rxSize)); err != nil {
			t.Fatal(err)
		}
	}
	if s.room(true) != 0 || s.room(false) != 0 {
		t.Fatal("growth budget")
	}
	total := 0
	for _, st := range s.streams {
		total += st.sendAllowance()
		if st.flow.txSize < MaxWindow && st.acceptGrant(uint64(st.flow.txSize+1)) == nil {
			t.Fatal("aggregate ceiling exceeded")
		}
	}
	if total != 4<<20 {
		t.Fatalf("credit = %d", total)
	}
	last := l.last
	if s.apply(l, frame.Record{Kind: 0x80, Epoch: 1}) != nil || !last.Equal(l.last) {
		t.Fatal("optional record counted as progress")
	}
	if s.apply(l, frame.Record{Kind: 0x80, Epoch: 2}) == nil {
		t.Fatal("optional record from another epoch")
	}
	for range 2*DefaultMaxStreams + 4 {
		if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.apply(l, frame.Record{Kind: frame.Ping, Epoch: 1}); !errors.Is(err, frame.ErrFrame) {
		t.Fatal("unbounded pending replies")
	}
}

func FuzzSettings(f *testing.F) {
	f.Add(localSettings(64, true, true).appendTo(nil))
	f.Add([]byte{0, 1, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := parseSettings(b, false); err == nil {
			choice := localSettings(0, true, true).intersect(p)
			if got, err := parseSettings(choice.appendTo(nil), true); err != nil || got != choice || got.limit() > DefaultMaxStreams || got.ceiling() > MaxWindow {
				t.Fatal("unstable settings selection")
			}
		}
	})
}

func TestSettingsLegacyPipelineWithLocalCap(t *testing.T) {
	s := newState(t.Context())
	defer s.cancel()
	s.exit = NewServer(ServerConfig{MaxStreams: 1})
	defer s.exit.Close()
	l := newLink(nil, 1)
	l.params = localSettings(1, false, false)
	if !s.attach(l, true) {
		t.Fatal("attach")
	}
	spec, err := frame.Target("tcp", "example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	s.high = 1
	s.create(1, "tcp", "example.test:80", spec)
	for id := uint32(2); id <= StreamLimit; id++ {
		if err := s.apply(l, frame.Record{Kind: frame.Open, Epoch: 1, ID: id, Body: spec}); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.streams) != 1 || len(l.pending) != StreamLimit-1 || localSettings(1, true, true).replyLimit() != 6 {
		t.Fatal("incorrect admission or reply budget")
	}
	for _, r := range l.pending {
		if r.Kind != frame.Reset || r.Pos != frame.Capacity {
			t.Fatal("wrong capacity reply")
		}
	}
}
