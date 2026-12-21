package pipe

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// The static vector starts at a fixture exporter output. TestF1PythonPeer
// in the parent package also exercises both real TLS exporter labels.
func TestF1DeviceVector(t *testing.T) {
	raw, err := os.ReadFile("../testdata/f1_frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Device, Challenge, Response string }
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	fixture := func(name string) []byte {
		b := sha256.Sum256([]byte("Mist F1 public test fixture: " + name))
		return b[:]
	}
	key := ed25519.NewKeyFromSeed(fixture("device"))
	pub := key.Public().(ed25519.PublicKey)
	digest := sha256.Sum256(pub)
	id := hex.EncodeToString(digest[:])
	identity := append(binary.BigEndian.AppendUint16(nil, uint16(len(id))), id...)
	msg := append(append([]byte(authContext), fixture("auth")...), identity...)
	if hex.EncodeToString(pub) != v.Device ||
		hex.EncodeToString(append([]byte{1}, fixture("nonce")...)) != v.Challenge ||
		hex.EncodeToString(append(identity, ed25519.Sign(key, msg)...)) != v.Response {
		t.Fatal("Ed25519 challenge or device response differs from the independent peer")
	}
}
