// Command mist-bench measures the session layer with deterministic duplex delay.
// No external listeners or traffic. A short read or a mismatched fixture fails the run.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"git.mistgate.app/mistgate/mist/session"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type packet struct {
	due time.Time
	b   []byte
}

func relay(ctx context.Context, in, out net.Conn, delay time.Duration, muted *atomic.Bool) {
	q := make(chan packet, 64)
	go func() {
		defer close(q)
		for {
			buf := make([]byte, 32<<10)
			n, e := in.Read(buf)
			if e != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case q <- packet{time.Now().Add(delay), buf[:n]}:
			}
		}
	}()
	defer out.Close()
	for m := range q {
		if wait := time.Until(m.due); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if muted != nil && muted.Load() {
			// The path silently stops forwarding in both directions. Keep
			// the connections open until the session detects the loss.
			<-ctx.Done()
			return
		}
		if _, e := out.Write(m.b); e != nil {
			return
		}
	}
}

type result struct {
	Trial, RTT  int
	H2Silent    bool
	Cut         bool
	Bytes       int
	Mbps        float64
	Next16KiBMS float64
	SHA256      string
	Epoch       uint64
	OriginOpens int32
	Error       string
}

func run(parent context.Context, body []byte, i, ms int, cut, h2 bool) (r result) {
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	r.Trial = i
	r.RTT = ms
	r.Cut = cut
	r.H2Silent = h2
	var hits atomic.Int32
	server := session.NewServer(session.ServerConfig{Dial: func(_ context.Context, id, network, addr string) (net.Conn, error) {
		hits.Add(1)
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var req [1]byte
			if _, e := io.ReadFull(b, req[:]); e == nil {
				b.Write(body)
				io.Copy(io.Discard, b)
			}
		}()
		return a, nil
	}})
	defer server.Close()
	var primary atomic.Pointer[context.CancelFunc]
	path := func(name string) session.Path {
		return session.Path{Name: name, Open: func(parent context.Context) (io.ReadWriteCloser, error) {
			ctx, stop := context.WithCancel(parent)
			a, b := net.Pipe()
			c, d := net.Pipe()
			context.AfterFunc(ctx, func() { a.Close(); b.Close(); c.Close(); d.Close() })
			if name == "A" {
				primary.Store(&stop)
			}
			delta := time.Duration(ms) * time.Millisecond / 2
			go relay(ctx, b, c, delta, nil)
			go relay(ctx, c, b, delta, nil)
			go func() { defer stop(); server.Serve(ctx, "test", d) }()
			return a, nil
		}}
	}
	paths := []session.Path{path("A"), path("B")}
	var quiet atomic.Bool
	if h2 {
		a, closeA := delayedH2(server, "A", ms, &quiet)
		b, closeB := delayedH2(server, "B", ms, nil)
		defer closeA()
		defer closeB()
		paths = []session.Path{a, b}
	}
	client, e := session.Connect(ctx, paths)
	if e != nil {
		r.Error = e.Error()
		return
	}
	defer client.Close()
	conn, e := client.DialContext(ctx, "tcp", "example.test:80")
	if e != nil {
		r.Error = e.Error()
		return
	}
	defer conn.Close()
	if _, e = conn.Write([]byte{1}); e != nil {
		r.Error = e.Error()
		return
	}
	got := make([]byte, len(body))
	var start, mid time.Time
	for _, end := range []int{64 << 10, len(body) / 2, len(body)/2 + (16 << 10), len(body) - (64 << 10), len(body)} {
		n, err := io.ReadFull(conn, got[r.Bytes:end])
		r.Bytes += n
		if err != nil {
			r.Error = err.Error()
			return
		}
		switch end {
		case 64 << 10:
			start = time.Now()
		case len(body) / 2:
			if cut {
				mid = time.Now()
				if h2 {
					quiet.Store(true)
				} else {
					(*primary.Load())()
				}
			}
		case len(body)/2 + (16 << 10):
			if cut {
				r.Next16KiBMS = float64(time.Since(mid).Microseconds()) / 1000
			}
		case len(body) - (64 << 10):
			if !cut {
				r.Mbps = float64((len(body)-(128<<10))*8) / time.Since(start).Seconds() / 1e6
			}
		}
	}
	r.SHA256 = fmt.Sprintf("%x", sha256.Sum256(got))
	r.OriginOpens = hits.Load()
	r.Epoch = client.Stats().Epoch
	if sha256.Sum256(got) != sha256.Sum256(body) || r.OriginOpens != 1 || r.Epoch != 1 && !cut || r.Epoch != 2 && cut {
		r.Error = "integrity or path invariant"
	}
	return
}
func main() {
	h2 := flag.Bool("h2", false, "use TLS/HTTP2 loopback with silent primary loss instead of a pipe close")
	rounds := flag.Int("rounds", 3, "rounds per RTT")
	kib := flag.Int("kib", 512, "payload size in KiB")
	flag.Parse()
	if *rounds < 1 || *rounds > 100 || *kib < 256 || *kib > 65536 {
		flag.Usage()
		os.Exit(2)
	}
	body := make([]byte, *kib<<10)
	for i := range body {
		body[i] = byte(i*191 + (i >> 12))
	}
	failed := false
	for i := 1; i <= *rounds; i++ {
		var wg sync.WaitGroup
		var rows [8]result
		for j, ms := range []int{50, 100, 200, 300} {
			for k := range 2 {
				wg.Go(func() { rows[j*2+k] = run(context.Background(), body, i, ms, (k+i)%2 == 0, *h2) })
			}
		}
		wg.Wait()
		for _, r := range rows {
			if r.Error != "" {
				failed = true
			}
			if e := json.NewEncoder(os.Stdout).Encode(r); e != nil {
				panic(e)
			}
		}
	}
	if failed {
		os.Exit(1)
	}
}
