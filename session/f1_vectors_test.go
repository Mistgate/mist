package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/mistgate/mist/frame"
)

// These are public, deterministic fixtures. No production entropy source is
// replaced. The Python peer independently reconstructs all full wire bytes.
func TestF1WireVectors(t *testing.T) {
	raw, err := os.ReadFile("../testdata/f1_frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct{ Wire map[string]string }
	if err = json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	read := func(name string, kind frame.Kind, epoch uint64) frame.Record {
		t.Helper()
		wire, err := hex.DecodeString(vectors.Wire[name])
		if err != nil || len(wire) < frame.Header {
			t.Fatalf("missing or malformed %s", name)
		}
		delete(vectors.Wire, name)
		codec := frame.Codec{Settings: true, Extensions: true}
		in := bytes.NewReader(wire)
		record, err := codec.Read(in)
		if err != nil || in.Len() != 0 || record.Kind != kind || record.Epoch != epoch {
			t.Fatalf("bad %s record", name)
		}
		if kind >= frame.Optional {
			if record.Body != nil {
				t.Fatalf("%s body not discarded", name)
			}
			record.Body = wire[frame.Header:]
		}
		var out bytes.Buffer
		if err = codec.Write(&out, record); err != nil || !bytes.Equal(out.Bytes(), wire) {
			t.Fatalf("%s did not round-trip", name)
		}
		return record
	}
	if r := read("window", frame.Window, 1); r.ID != 7 || r.Pos != 131072 {
		t.Fatal("wrong absolute window")
	}
	if r := read("optional", frame.Optional, 2); r.Pos != 1<<40+7 || r.ID != 123 || string(r.Body) != "optional" {
		t.Fatal("optional header")
	}
	read("optional_max", 0xff, 2)

	selected := settings{initial: 32768, maximum: 2097152, streams: 48, caps: 1}
	checkSettings := func(l *link, kind frame.Kind, body []byte) {
		t.Helper()
		if err := l.selectSettings(48, kind, body); err != nil || l.params != selected || !l.window {
			t.Fatalf("wrong selection on %d: %v", kind, err)
		}
	}
	plain := &link{settings: true, window: true}
	for _, kind := range []frame.Kind{frame.Start, frame.Resume} {
		name, epoch := "settings_start", uint64(1)
		if kind == frame.Resume {
			name, epoch = "settings_resume", 2
		}
		body := read(name, kind, epoch).Body
		if len(body) < 32 {
			t.Fatal("missing ticket")
		}
		for i, b := range body[:32] {
			if int(b) != i {
				t.Fatal("changed v1 ticket")
			}
		}
		checkSettings(plain, kind, body[32:])
	}
	if err = plain.confirmSettings(selected, read("settings_welcome", frame.Welcome, 1).Body, true); err != nil {
		t.Fatal(err)
	}

	fixture := func(name string) secret { return sha256.Sum256([]byte("Mist F1 public test fixture: " + name)) }
	seed := fixture("attempt")
	id := ticket(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey))
	for _, prefix := range []string{"bearer", "device"} {
		path := func(name string, epoch uint64) *link {
			binding := fixture(name)
			return &link{binding: binding[:], device: prefix == "device", epoch: epoch, settings: true, window: true}
		}
		request := func(name string, l *link, kind frame.Kind) (proofRequest, []byte) {
			t.Helper()
			body := read(name, kind, l.epoch).Body
			if len(body) < 32 || ticket(body) != id {
				t.Fatal("session ID mismatch")
			}
			q, params, err := readProof(body[32:])
			if err != nil {
				t.Fatal(err)
			}
			checkSettings(l, kind, params)
			return q, params
		}
		start := func(name string, l *link, retry bool) *serverProof {
			t.Helper()
			q, params := request(name, l, frame.Start)
			p := newServerProof(l, id, q, params)
			if p == nil || (len(q.retrySig) != 0) != retry {
				t.Fatalf("bad %s proof", name)
			}
			p.tokenKey = fixture("token")
			return p
		}
		current := path("A", 1)
		p := start(prefix+"_start", current, false)
		if current.device {
			current = path("B", 2)
			p = start("device_retry", current, true)
		}
		var client clientProof
		welcome := func(name string, l *link, initial bool) {
			t.Helper()
			body := read(name, frame.Welcome, l.epoch).Body
			settings, err := client.welcome(l, body)
			if err != nil || client.issued != l.epoch || client.token != p.token(id, l.epoch) {
				t.Fatalf("bad token in %s", name)
			}
			if err = l.confirmSettings(selected, settings, initial); err != nil {
				t.Fatal(err)
			}
		}
		welcome(prefix+"_welcome", current, true)
		next := path("C", 5)
		q, params := request(prefix+"_resume", next, frame.Resume)
		st := &state{epoch: current.epoch, confirmed: true}
		if q.issued != client.issued || p.verify(st, next, id, q, params, time.Time{}) != freshProof {
			t.Fatalf("bad %s RESUME", prefix)
		}
		if next.device {
			welcome("rotated_welcome", next, false)
		}
	}
	if len(vectors.Wire) != 0 {
		t.Fatal("unchecked F1 frames")
	}
}
