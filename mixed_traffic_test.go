package mist

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// No sleeps or injected RTT. Each stream has at most one outstanding
// request. All replies are checked, including the final round of bulk I/O.
func TestF5MixedTraffic(t *testing.T) {
	if os.Getenv("MIST_F5_MIXED") != "1" {
		t.Skip("set MIST_F5_MIXED=1 for the loopback contention experiment")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	addr, _, hits := streamEchoServer(t, deadline)
	exit := session.NewServer(session.ServerConfig{Dial: func(c context.Context, _ string, network, target string) (net.Conn, error) {
		if target != addr || network != "tcp" {
			return nil, session.ErrRefused
		}
		return new(net.Dialer).DialContext(c, network, target)
	}})
	defer exit.Close()
	var hello atomic.Int32
	a := pathServer(t, pipe.Handler(func(k string) (string, bool) { return "local", k == "fixture" }, exit.Serve), &hello)
	client, err := NewClient(ctx, []string{a.URL + "/mist/v1"}, "fixture", a.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	const workers = 8
	const bulkSize = 64 << 10
	const samples = 256
	var conns [workers + 1]net.Conn
	for i := range conns {
		conn, e := client.DialContext(ctx, "tcp", addr)
		if e != nil {
			t.Fatal(e)
		}
		conn.SetDeadline(deadline)
		conns[i] = conn
		defer conn.Close()
	}
	exchange := func(conn net.Conn, send, recv []byte) error {
		if n, e := conn.Write(send); e != nil {
			return e
		} else if n != len(send) {
			return io.ErrShortWrite
		}
		if _, e := io.ReadFull(conn, recv); e != nil {
			return e
		}
		if !bytes.Equal(send, recv) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	var wg, started sync.WaitGroup
	var rounds atomic.Int64
	started.Add(workers)
	done := make(chan struct{})
	for i := range workers {
		wg.Go(func() {
			send := streamPayload(i, 0, bulkSize)
			recv := make([]byte, len(send))
			for seq := 0; ; seq++ {
				send[0] = byte(seq)
				e := exchange(conns[i], send, recv)
				if seq == 0 {
					started.Done()
				}
				if e != nil {
					t.Errorf("bulk stream %d: %v", i, e)
					return
				}
				rounds.Add(1)
				select {
				case <-done:
					return
				default:
				}
			}
		})
	}
	started.Wait()
	var durations []float64
	request, reply := make([]byte, 64), make([]byte, 64)
	start := time.Now()
	initial := rounds.Load()
	var fail error
	for i := range samples {
		request[0] = byte(i)
		at := time.Now()
		fail = exchange(conns[workers], request, reply)
		if fail != nil {
			break
		}
		durations = append(durations, float64(time.Since(at))/float64(time.Millisecond))
	}
	count, elapsed := rounds.Load()-initial, time.Since(start)
	close(done)
	wg.Wait()
	if fail != nil || count <= 0 || client.Stats().Epoch != 1 || hits.Load() != workers+1 {
		t.Fatalf("requests=%d bulk=%d failure=%v stats=%+v", len(durations), count, fail, client.Stats())
	}
	slices.Sort(durations)
	t.Logf("samples=%d workers=%d bytes_each=%d p50_ms=%.4f p95_ms=%.4f p99_ms=%.4f bulk_rounds=%d aggregate_mbps=%.2f", samples, workers, bulkSize, durations[127], durations[243], durations[253], count, float64(count*2*bulkSize*8)/elapsed.Seconds()/1e6)
}
