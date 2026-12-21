package main

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Delay the encrypted bytes, including the cold connection on B. No
// system proxy, public destination, or external name resolution is used.
func delayedH2(s *session.Server, name string, ms int, mute *atomic.Bool, device *pipe.Device) (session.Path, func()) {
	var handler http.Handler
	if device != nil {
		pub := device.PrivateKey.Public().(ed25519.PublicKey)
		handler = pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == device.ID }, s.Serve)
	} else {
		handler = pipe.Handler(func(key string) (string, bool) { return "test", key == "local-only" }, s.Serve)
	}
	target := httptest.NewUnstartedServer(handler)
	target.EnableHTTP2 = true
	target.StartTLS()
	path := session.Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
		tr := target.Client().Transport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.ForceAttemptHTTP2 = true
		tr.DialContext = func(dial context.Context, network, addr string) (net.Conn, error) {
			conn, err := new(net.Dialer).DialContext(dial, "tcp", target.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			a, b := net.Pipe()
			context.AfterFunc(ctx, func() { a.Close(); b.Close(); conn.Close() })
			delta := time.Duration(ms) * time.Millisecond / 2
			go relay(ctx, b, conn, delta, mute)
			go relay(ctx, conn, b, delta, mute)
			return a, nil
		}
		context.AfterFunc(ctx, tr.CloseIdleConnections)
		client := &http.Client{Transport: tr}
		if device != nil {
			return pipe.DialDevice(ctx, client, target.URL+"/mist/v1", *device)
		}
		return pipe.Dial(ctx, client, target.URL+"/mist/v1", "local-only")
	}}
	return path, target.Close
}
