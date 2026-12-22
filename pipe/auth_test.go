package pipe

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDeviceRecordRequiresExactID(t *testing.T) {
	d, key := testDevice(t)
	// Model a registry which ignores case and whitespace. Even a signature
	// valid for this key must not open another principal's quota.
	auth := Authenticator{Lookup: func(_ context.Context, id string) (DeviceRecord, error) {
		if !strings.EqualFold(strings.TrimSpace(id), d.ID) {
			return DeviceRecord{}, ErrUnauthorized
		}
		return DeviceRecord{ID: d.ID, PublicKey: key}, nil
	}}
	accepted := make(chan string, 3)
	srv, ctx := endpoint(t, HandlerWithAuth(auth, func(ctx context.Context, id string, _ io.ReadWriteCloser) {
		accepted <- id
		<-ctx.Done()
	}))
	for _, alias := range []string{strings.ToUpper(d.ID), d.ID + " "} {
		other := d
		other.ID = alias
		if _, err := DialDevice(ctx, srv.Client(), srv.URL, other); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("alias: %v", err)
		}
	}
	rw, err := DialDevice(ctx, srv.Client(), srv.URL, d)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	if id := await(t, accepted); id != d.ID || len(accepted) != 0 {
		t.Fatal("unexpected authenticated identity")
	}
}

func TestAuthStoreVerdicts(t *testing.T) {
	d, pub := testDevice(t)
	for _, tc := range []struct {
		name      string
		err       error
		temporary bool
	}{
		{"unknown", nil, false},
		{"revoked", fmt.Errorf("private record: %w", ErrUnauthorized), false},
		{"outage", errors.New("private record unavailable"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Even a well-formed record cannot override an error.
			id := d.ID
			if tc.err == nil {
				id = ""
			}
			auth := Authenticator{
				Authorize: func(context.Context, string) (string, error) { return id, tc.err },
				Lookup: func(context.Context, string) (DeviceRecord, error) {
					return DeviceRecord{ID: id, PublicKey: pub}, tc.err
				},
			}
			srv, ctx := endpoint(t, HandlerWithAuth(auth, func(context.Context, string, io.ReadWriteCloser) { t.Error("unauthorized stream") }))
			for _, device := range []bool{false, true} {
				var err error
				if device {
					_, err = DialDevice(ctx, srv.Client(), srv.URL, d)
				} else {
					_, err = Dial(ctx, srv.Client(), srv.URL, key)
				}
				if err == nil || strings.Contains(err.Error(), "private record") || errors.Is(err, ErrUnauthorized) == tc.temporary || errors.Is(err, ErrProtocol) {
					t.Fatalf("device=%v: %v", device, err)
				}
			}
		})
	}
}

func TestCancelledLookupCannotAuthenticate(t *testing.T) {
	d, pub := testDevice(t)
	started, finished := make(chan struct{}), make(chan struct{})
	var served atomic.Int32
	auth := Authenticator{Lookup: func(ctx context.Context, id string) (DeviceRecord, error) {
		close(started)
		<-ctx.Done()
		close(finished)
		return DeviceRecord{ID: id, PublicKey: pub}, nil
	}}
	gate := NewAdmission(AdmissionConfig{MaxPending: 1})
	h := gate.HandlerWithAuth(auth, func(context.Context, string, io.ReadWriteCloser) { served.Add(1) })
	done := make(chan struct{})
	srv, ctx := endpoint(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		h.ServeHTTP(w, r)
	}))
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := DialDevice(attempt, srv.Client(), srv.URL, d); result <- err }()
	await(t, started)
	cancel()
	if err := await(t, result); err == nil {
		t.Fatal("canceled lookup succeeded")
	}
	await(t, finished)
	await(t, done)
	if served.Load() != 0 || len(gate.pending) != 0 {
		t.Fatal("late authorization or leaked admission slot")
	}
}

func TestDeviceLogRedaction(t *testing.T) {
	d, _ := testDevice(t)
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("test", "device", d, "pointer", &d)
	output := buf.String()
	if !strings.Contains(output, d.ID) || strings.Contains(output, "PrivateKey") || strings.Contains(output, base64.StdEncoding.EncodeToString(d.PrivateKey)) {
		t.Fatal("structured device log must contain the ID and no private key")
	}
}
