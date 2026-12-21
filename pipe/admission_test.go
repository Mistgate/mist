package pipe

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestAdmissionHoldsOnlyAuthentication(t *testing.T) {
	a := NewAdmission(AdmissionConfig{MaxPending: 1})
	started, proceed := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	auth := func(k string) (string, bool) {
		if calls.Add(1) == 1 {
			close(started)
			<-proceed
		}
		return authorize(k)
	}
	serve := func(_ context.Context, _ string, rw io.ReadWriteCloser) { io.Copy(rw, rw) }
	srv, ctx := endpoint(t, a.HandlerWithDevices(auth, nil, serve))
	type result struct {
		rw  io.ReadWriteCloser
		err error
	}
	done := make(chan result, 1)
	go func() { rw, err := Dial(ctx, srv.Client(), srv.URL, key); done <- result{rw, err} }()
	select {
	case <-started:
	case <-ctx.Done():
		close(proceed)
		t.Fatal(ctx.Err())
	}
	_, err := Dial(ctx, srv.Client(), srv.URL, key)
	close(proceed)
	if !errors.Is(err, ErrBusy) || calls.Load() != 1 {
		t.Fatalf("limit reached callback: %v, %d", err, calls.Load())
	}
	r := await(t, done)
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.rw.Close()
	if _, err := Dial(ctx, srv.Client(), srv.URL, "wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	// Both a live session and a rejected proof must release the handshake slot.
	second := open(t, srv, ctx)
	if _, err := second.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(second, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatal("bad echo")
	}
}

func TestAdmissionPeerCannotHoldEverySlot(t *testing.T) {
	a := NewAdmission(AdmissionConfig{MaxPending: 16, PeerPending: 2})
	acquire := func(peer string) (func(), bool) {
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.RemoteAddr = peer
		return a.acquire(req)
	}
	var held []func()
	// Rotating addresses inside one IPv6 /64 is one peer.
	for i, peer := range []string{"[2001:db8::1]:1", "[2001:db8::2]:1", "[2001:db8::3]:1"} {
		release, ok := acquire(peer)
		if ok != (i < 2) {
			t.Fatalf("%s admitted=%v", peer, ok)
		}
		if ok {
			held = append(held, release)
		}
	}
	if _, ok := acquire("[2001:db8:0:1::1]:1"); !ok {
		t.Fatal("neighbouring /64 refused")
	}
	if _, ok := acquire("192.0.2.1:1"); !ok {
		t.Fatal("other peer refused")
	}
	held[0]()
	if _, ok := acquire("[2001:db8::4]:1"); !ok {
		t.Fatal("released slot not returned to the peer")
	}
}

func TestAdmissionPeerAndRefill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := NewAdmission(AdmissionConfig{MaxPending: 1, PerIP: 1, Burst: 2, MaxIPs: 2})
		test := func(peer string, want bool) {
			t.Helper()
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.RemoteAddr = peer
			req.Header.Set("X-Forwarded-For", "192.0.2.123")
			release, ok := a.acquire(req)
			if ok {
				release()
				release()
			}
			if ok != want || len(a.pending) != 0 {
				t.Fatalf("peer %s: %v", peer, ok)
			}
		}
		test("127.0.0.1:123", true)
		test("[::ffff:127.0.0.1]:1000", true)
		test("127.0.0.1:124", false)
		test("invalid", false)
		test("127.0.0.2:125", true)
		test("127.0.0.3:126", false)
		time.Sleep(time.Second)
		test("127.0.0.1:123", true)
		test("127.0.0.1:124", false)
		time.Sleep(2 * time.Second)
		test("127.0.0.3:126", true)
	})
}
