package mist

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

func streamEchoServer(t *testing.T, deadline time.Time) (string, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { origin.Close() })
	var active, accepted atomic.Int32
	go func() {
		for {
			conn, err := origin.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			active.Add(1)
			go func() {
				defer active.Add(-1)
				defer conn.Close()
				conn.SetDeadline(deadline)
				io.Copy(conn, conn)
			}()
		}
	}()
	return origin.Addr().String(), &active, &accepted
}

func streamPayload(i, round, size int) []byte {
	buf := make([]byte, size)
	rand.NewChaCha8([32]byte{byte(i), byte(round)}).Read(buf)
	return buf
}

func TestParallelStreamsAcrossH2Paths(t *testing.T) {
	t.Run("default", func(t *testing.T) { exerciseParallelStreams(t, 0, 0, 64) })
	t.Run("client-cap", func(t *testing.T) { exerciseParallelStreams(t, 19, 29, 19) })
	t.Run("server-cap", func(t *testing.T) { exerciseParallelStreams(t, 29, 19, 19) })
	t.Run("ceiling", func(t *testing.T) {
		exerciseParallelStreams(t, 1000, 1000, session.MaxStreamLimit)
	})
	// One side alone cannot raise the default.
	t.Run("client-asks", func(t *testing.T) { exerciseParallelStreams(t, 1000, 0, 64) })
	t.Run("server-allows", func(t *testing.T) { exerciseParallelStreams(t, 0, 1000, 64) })
}

func exerciseParallelStreams(t *testing.T, clientLimit, serverLimit, limit int) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	addr, active, accepted := streamEchoServer(t, deadline)
	exit := session.NewServer(session.ServerConfig{
		MaxStreams: serverLimit,
		Dial: func(ctx context.Context, _ string, network, addr string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, addr)
		},
	})
	defer exit.Close()
	handler := pipe.Handler(func(k string) (string, bool) { return "device", k == "fixture" }, exit.Serve)
	var helloA, helloB atomic.Int32
	a := pathServer(t, handler, &helloA)
	b := pathServer(t, handler, &helloB)
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	roots.AddCert(b.Certificate())
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}}
	defer hc.CloseIdleConnections()
	urls := []string{a.URL + "/mist/v1", b.URL + "/mist/v1"}
	var client *session.Client
	var err error
	if clientLimit == 0 {
		client, err = NewClient(ctx, urls, "fixture", hc)
	} else {
		client, err = NewClientWithOptions(ctx, urls, "fixture", hc, session.Options{MaxStreams: clientLimit})
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if got := client.Stats().StreamLimit; got != limit {
		t.Fatalf("negotiated %d streams, want %d", got, limit)
	}
	streams := make([]net.Conn, limit)
	parallel := func(first int, fn func(int)) {
		t.Helper()
		var wg sync.WaitGroup
		for i := first; i < limit; i++ {
			wg.Go(func() { fn(i) })
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
	}
	// Windows refuses connections beyond a listen backlog of 200. Hold the turn
	// until an echo proves that the origin has accepted this one.
	dialing := make(chan struct{}, 64)
	open := func(i int) {
		dialing <- struct{}{}
		defer func() { <-dialing }()
		conn, err := client.DialContext(ctx, "tcp", addr)
		if err != nil {
			t.Errorf("stream %d open: %v", i, err)
			return
		}
		conn.SetDeadline(deadline)
		streams[i] = conn
		var echo [1]byte
		if _, err := conn.Write(echo[:]); err != nil {
			t.Errorf("stream %d first write: %v", i, err)
		} else if _, err := io.ReadFull(conn, echo[:]); err != nil {
			t.Errorf("stream %d first echo: %v", i, err)
		}
	}
	send := func(i int, data []byte) {
		if n, err := streams[i].Write(data); err != nil || n != len(data) {
			t.Errorf("stream %d sent %d/%d: %v", i, n, len(data), err)
		}
	}
	receive := func(i int, want []byte) {
		got := make([]byte, len(want))
		if n, err := io.ReadFull(streams[i], got); err != nil || !bytes.Equal(got, want) {
			t.Errorf("stream %d echo mismatch after %d/%d bytes: %v", i, n, len(want), err)
		}
	}
	wait := func(what string, ready func() bool) {
		t.Helper()
		for !ready() {
			if ctx.Err() != nil {
				t.Fatalf("waiting for %s: %+v, active=%d accepted=%d exit=%v", what, client.Stats(), active.Load(), accepted.Load(), exit.Counts())
			}
			time.Sleep(time.Millisecond)
		}
	}
	roundTrip := func(i, round, size int) {
		data := streamPayload(i, round, size)
		send(i, data)
		receive(i, data)
	}
	checkFull := func(path string, epoch uint64) {
		t.Helper()
		stats := client.Stats()
		if !stats.Connected || stats.Path != path || stats.Epoch != epoch ||
			stats.StreamLimit != limit || stats.Streams != limit || exit.Counts()["device"] != 1 ||
			int(active.Load()) != limit || int(accepted.Load()) != limit {
			t.Fatalf("expected %d live streams on %s at epoch %d: %+v, active=%d accepted=%d exit=%v",
				limit, path, epoch, stats, active.Load(), accepted.Load(), exit.Counts())
		}
		if _, err := client.DialContext(ctx, "tcp", addr); !errors.Is(err, session.ErrCapacity) {
			t.Fatalf("stream %d: got %v, want ErrCapacity", limit+1, err)
		}
	}

	parallel(0, open)
	parallel(0, func(i int) { roundTrip(i, 1, 1024) })
	checkFull(a.Listener.Addr().String(), 1)

	// Stop reading stream zero after one byte. Its response is larger than
	// the initial credit and must not prevent other streams from resuming.
	slow := streamPayload(0, 2, 2*session.Window)
	written := make(chan error, 1)
	go func() {
		_, err := streams[0].Write(slow)
		written <- err
	}()
	receive(0, slow[:1])
	parallel(1, func(i int) { send(i, streamPayload(i, 2, 16<<10)) })
	a.CloseClientConnections()
	wait("resume on B", func() bool {
		s := client.Stats()
		return s.Connected && s.Path == b.Listener.Addr().String()
	})
	parallel(1, func(i int) {
		receive(i, streamPayload(i, 2, 16<<10))
		roundTrip(i, 3, 32<<10)
	})
	receive(0, slow[1:])
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	roundTrip(0, 3, 1024)
	checkFull(b.Listener.Addr().String(), 2)

	streams[0].Close()
	wait("one free slot", func() bool { return client.Stats().Streams == limit-1 && int(active.Load()) == limit-1 })
	open(0)
	if t.Failed() {
		t.FailNow()
	}
	roundTrip(0, 4, 1024)
	for _, conn := range streams {
		conn.Close()
	}
	wait("stream cleanup", func() bool { return client.Stats().Streams == 0 && active.Load() == 0 })
	client.Close()
	wait("session cleanup", func() bool { return len(exit.Counts()) == 0 })
	if stats := client.Stats(); stats.Buffered != 0 || stats.Connected || int(accepted.Load()) != limit+1 {
		t.Fatalf("after close: %+v, accepted=%d", stats, accepted.Load())
	}
}
