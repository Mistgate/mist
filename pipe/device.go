package pipe

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"strconv"
)

const (
	authHeader        = "Mist-Auth"
	deviceAuth        = "ed25519-v1"
	authExporterLabel = "EXPORTER-mist-auth"
	authContext       = "mist-pipe-v1 auth"
)

// Device holds a stable non-secret identifier (1..4096 bytes) and its local
// Ed25519 signing key. Keep the key private and immutable throughout DialDevice.
type Device struct {
	ID         string
	PrivateKey ed25519.PrivateKey
}

// String and GoString keep the private key out of logs and %v output.
func (d Device) String() string   { return "device " + d.ID }
func (d Device) GoString() string { return "pipe.Device{ID: " + strconv.Quote(d.ID) + "}" }

// LogValue also redacts the key for structured handlers that serialize
// ordinary structs as JSON instead of calling String.
func (d Device) LogValue() slog.Value { return slog.StringValue(d.String()) }

// DialDevice requires device authentication, tlv-v1 and proof-v1. Failure
// to negotiate any of these aborts the handshake before sending a signature.
func DialDevice(parent context.Context, hc *http.Client, url string, device Device) (io.ReadWriteCloser, error) {
	if len(device.ID) == 0 || len(device.ID) > credentialLimit ||
		len(device.PrivateKey) != ed25519.PrivateKeySize ||
		!device.PrivateKey.Equal(ed25519.NewKeyFromSeed(device.PrivateKey.Seed())) {
		return nil, ErrUnauthorized
	}
	return dial(parent, hc, url, "", &device)
}

// The TLS exporter is scoped to the current HTTP/2 stream by the server's
// fresh nonce. Its label is distinct from the session channel binding.
func signedMessage(cs *tls.ConnectionState, nonce, identity []byte) ([]byte, error) {
	binding, err := cs.ExportKeyingMaterial(authExporterLabel, nonce, bindingSize)
	if err != nil {
		return nil, ErrProtocol
	}
	msg := append([]byte(authContext), binding...)
	return append(msg, identity...), nil
}

func (d Device) response(cs *tls.ConnectionState, body io.Reader, nonce []byte) ([]byte, error) {
	var version [1]byte
	if _, err := io.ReadFull(body, version[:]); err != nil {
		return nil, err
	}
	if version[0] != 1 {
		return nil, ErrProtocol
	}
	if _, err := io.ReadFull(body, nonce); err != nil {
		return nil, err
	}
	identity := binary.BigEndian.AppendUint16(nil, uint16(len(d.ID)))
	identity = append(identity, d.ID...)
	msg, err := signedMessage(cs, nonce, identity)
	if err != nil {
		return nil, err
	}
	return append(identity, ed25519.Sign(d.PrivateKey, msg)...), nil
}

func (a Authenticator) authenticateDevice(req *http.Request, nonce []byte) (string, error) {
	var size [2]byte
	if _, err := io.ReadFull(req.Body, size[:]); err != nil {
		return "", ErrUnauthorized
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 || n > credentialLimit {
		return "", ErrUnauthorized
	}
	identity := make([]byte, 2+n)
	copy(identity, size[:])
	var sig [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(req.Body, identity[2:]); err != nil {
		return "", ErrUnauthorized
	}
	if _, err := io.ReadFull(req.Body, sig[:]); err != nil {
		return "", ErrUnauthorized
	}
	id := string(identity[2:])
	record, err := a.Lookup(req.Context(), id)
	if err != nil {
		return "", err
	}
	if record.ID != id || len(record.PublicKey) != ed25519.PublicKeySize {
		return "", ErrUnauthorized
	}
	msg, err := signedMessage(req.TLS, nonce, identity)
	if err != nil || !ed25519.Verify(record.PublicKey, msg, sig[:]) {
		return "", ErrUnauthorized
	}
	return record.ID, nil
}
