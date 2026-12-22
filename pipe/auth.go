package pipe

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
)

// DeviceRecord is the authoritative identity and verification key returned by
// the device registry. ID must match the signed device ID byte for byte.
type DeviceRecord struct {
	ID        string
	PublicKey ed25519.PublicKey
}

// Authenticator enables each credential type whose callback is non-nil.
// Authorize maps an opaque credential to a stable, canonical device ID.
// Lookup returns the stored record for an exact, case-sensitive device ID.
//
// Return ErrUnauthorized (or an empty ID and nil error) for an unknown or
// revoked credential. Other errors mean no decision is available: the path
// closes without sending a verdict and may be retried within the client's
// existing budget. No error details are sent to the peer. Callbacks run
// concurrently and must respect the request's authentication deadline.
type Authenticator struct {
	Authorize func(ctx context.Context, credential string) (string, error)
	Lookup    func(ctx context.Context, id string) (DeviceRecord, error)
}

func legacyAuthenticator(authorize func(string) (string, bool), lookup func(string) (ed25519.PublicKey, bool)) Authenticator {
	var auth Authenticator
	if authorize != nil {
		auth.Authorize = func(_ context.Context, key string) (string, error) {
			principal, ok := authorize(key)
			if !ok {
				return "", ErrUnauthorized
			}
			return principal, nil
		}
	}
	if lookup != nil {
		auth.Lookup = func(_ context.Context, id string) (DeviceRecord, error) {
			key, ok := lookup(id)
			if !ok {
				return DeviceRecord{}, ErrUnauthorized
			}
			// Legacy lookups promise exact matching but cannot return a
			// canonical ID for us to compare independently.
			return DeviceRecord{ID: id, PublicKey: key}, nil
		}
	}
	return auth
}

func (a Authenticator) authenticate(ctx context.Context, body io.Reader) (string, error) {
	var size [2]byte
	if _, err := io.ReadFull(body, size[:]); err != nil {
		return "", ErrUnauthorized
	}
	n := binary.BigEndian.Uint16(size[:])
	if n == 0 || n > credentialLimit {
		return "", ErrUnauthorized
	}
	key := make([]byte, n)
	if _, err := io.ReadFull(body, key); err != nil {
		return "", ErrUnauthorized
	}
	return a.Authorize(ctx, string(key))
}
