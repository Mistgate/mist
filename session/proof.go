package session

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"github.com/mistgate/mist/frame"
)

const (
	tagToken uint16 = 6 // WELCOME: token (32 bytes)
	tagProof uint16 = 8 // issuing epoch (8), MAC (32), optional START retry signature (64)
	// A lost WELCOME on RESUME may be retried with the previous token for the
	// whole default client retry budget. A shorter window turns two lost
	// replies on a bad link into a terminal REJECT while the client could
	// still recover.
	retryGrace = defaultRetryBudget
)

type secret [sha256.Size]byte

// The transport owns the TLS exporter and must return a fresh per-path
// binding. A device path can never fall back to the bearer session profile.
func (l *link) validBinding() bool {
	if l.binding == nil {
		return !l.device
	}
	return l.settings && len(l.binding) == sha256.Size
}

// Only the first authenticated path derives the session key. Later paths
// contribute their own exporter to the proof, never replacing this key.
func sessionKey(binding []byte, id ticket) (secret, error) {
	key, err := hkdf.Key(sha256.New, binding, id[:], "mist-session-v1", sha256.Size)
	if err != nil {
		return secret{}, frame.ErrFrame
	}
	return secret(key), nil
}

func pathProof(key secret, kind frame.Kind, l *link, id ticket, issued uint64, token secret, params []byte) []byte {
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte("mist-resume-v1"))
	mode := byte(0)
	if l.device {
		mode = 1
	}
	mac.Write([]byte{byte(kind), mode})
	mac.Write(l.binding)
	mac.Write(binary.BigEndian.AppendUint64(nil, l.epoch))
	mac.Write(id[:])
	mac.Write(binary.BigEndian.AppendUint64(nil, issued))
	mac.Write(token[:])
	mac.Write(params)
	return mac.Sum(nil)
}

type clientProof struct {
	id         ticket             // public, unrelated to the legacy bearer ticket
	startKey   ed25519.PrivateKey // only retained until the initial handshake completes
	key, token secret
	issued     uint64
}

// The caller commits this candidate only after validating the full WELCOME.
// A failed path therefore never spends the client's last usable token.
func (p *clientProof) request(l *link, kind frame.Kind, offer settings) ([]byte, error) {
	retry := kind == frame.Start && p.startKey != nil
	if kind == frame.Start {
		if !retry {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			*p = clientProof{id: ticket(pub), startKey: priv}
		}
		key, err := sessionKey(l.binding, p.id)
		if err != nil {
			return nil, err
		}
		p.key = key
	}
	params := offer.appendTo(nil)
	be := binary.BigEndian
	b := be.AppendUint16(p.id[:], tagProof)
	mac := pathProof(p.key, kind, l, p.id, p.issued, p.token, params)
	var sig []byte
	if retry {
		// Prove continuity even when we don't know which initial START
		// reached the exit. Never use a device or bearer key for this.
		sig = ed25519.Sign(p.startKey, startRetryMessage(mac))
	}
	b = be.AppendUint16(b, uint16(8+len(mac)+len(sig)))
	b = be.AppendUint64(b, p.issued)
	b = append(b, mac...)
	b = append(b, sig...)
	return append(b, params...), nil
}

func (p *clientProof) welcome(l *link, b []byte) ([]byte, error) {
	be := binary.BigEndian
	if len(b) <= 4+sha256.Size || be.Uint16(b) != tagToken || be.Uint16(b[2:]) != sha256.Size {
		return nil, frame.ErrFrame
	}
	p.issued = l.epoch
	p.token = secret(b[4:])
	return b[4+sha256.Size:], nil
}

func startRetryMessage(mac []byte) []byte {
	return append([]byte("mist-start-retry-v1"), mac...)
}

type proofRequest struct {
	issued        uint64
	mac, retrySig []byte
}

// Split the mandatory prefix before parsing the remaining settings. The
// record decoder already checked the outer size and the 32-byte identifier.
func readProof(body []byte) (proofRequest, []byte, error) {
	be := binary.BigEndian
	const fixed = 4 + 8 + sha256.Size
	if len(body) <= fixed || be.Uint16(body) != tagProof {
		return proofRequest{}, nil, frame.ErrFrame
	}
	n := 4 + int(be.Uint16(body[2:]))
	if len(body) <= n || (n != fixed && n != fixed+ed25519.SignatureSize) {
		return proofRequest{}, nil, frame.ErrFrame
	}
	return proofRequest{be.Uint64(body[4:]), body[12:fixed], body[fixed:n]}, body[n:], nil
}

type serverProof struct {
	key, tokenKey secret
	initialEpoch  uint64
	retryEpoch    uint64
	retryUntil    time.Time
}

// A server-only random key allows checking a previously issued token for
// any epoch with constant storage. Tokens travel only in protected WELCOME.
func (p *serverProof) token(id ticket, epoch uint64) secret {
	mac := hmac.New(sha256.New, p.tokenKey[:])
	mac.Write([]byte("mist-token-v1"))
	mac.Write(id[:])
	mac.Write(binary.BigEndian.AppendUint64(nil, epoch))
	return secret(mac.Sum(nil))
}

func (p *serverProof) welcome(id ticket, l *link) []byte {
	token := p.token(id, l.epoch)
	b := binary.BigEndian.AppendUint16(nil, tagToken)
	b = binary.BigEndian.AppendUint16(b, sha256.Size)
	b = append(b, token[:]...)
	return l.params.appendTo(b)
}

func newServerProof(l *link, id ticket, q proofRequest, params []byte) *serverProof {
	key, err := sessionKey(l.binding, id)
	if err != nil || q.issued != 0 || !hmac.Equal(q.mac, pathProof(key, frame.Start, l, id, 0, secret{}, params)) {
		return nil
	}
	if len(q.retrySig) != 0 && !ed25519.Verify(id[:], startRetryMessage(q.mac), q.retrySig) {
		return nil
	}
	p := &serverProof{key: key, initialEpoch: l.epoch}
	rand.Read(p.tokenKey[:])
	return p
}

type proofResult uint8

const (
	invalidProof proofResult = iota
	freshProof
	lostWelcome
	reusedToken
)

// Call under both registry and state locks. Invalid MACs, stale epochs and
// captured requests on another TLS path never evict a live session.
func (p *serverProof) verify(s *state, l *link, id ticket, q proofRequest, params []byte, now time.Time) proofResult {
	if len(q.retrySig) != 0 || q.issued == 0 || q.issued > s.epoch || l.epoch <= s.epoch {
		return invalidProof
	}
	token := p.token(id, q.issued)
	if !hmac.Equal(q.mac, pathProof(p.key, frame.Resume, l, id, q.issued, token, params)) {
		return invalidProof
	}
	if q.issued == s.epoch {
		return freshProof
	}
	if q.issued == p.retryEpoch && !s.confirmed {
		if now.Before(p.retryUntil) {
			return lostWelcome
		}
		// No proof that the peer received a replacement token. Deny
		// expired retries without treating a long outage as theft.
		return invalidProof
	}
	return reusedToken
}

func (p *serverProof) rotate(result proofResult, issued uint64, now time.Time) {
	// A fresh token opens a single, fixed grace period. Retries after
	// lost responses can never advance the deadline.
	if result == freshProof {
		p.retryEpoch, p.retryUntil = issued, now.Add(retryGrace)
	}
}
