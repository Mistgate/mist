// Command mist-bench measures the session layer with deterministic duplex delay.
// No external listeners or traffic. A short read or a mismatched fixture fails the run.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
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
	ProtectedResume, DeviceAuthenticated bool
	ResumeReuses                         uint64
	Trial, RTT                           int
	H2Silent                             bool
	Cut                                  bool
	Upload                               bool
	Bytes                                int
	Mbps                                 float64
	TransferMS                           float64
	FullMbps                             float64
	Next16KiBMS                          float64
	SwitchMS                             float64             `json:",omitempty"`
	SwitchCause                          session.SwitchCause `json:",omitempty"`
	RecoveryMS                           float64             `json:",omitempty"`
	Suspicions, Averted                  uint64              `json:",omitempty"`
	PauseToleranceMS                     float64             `json:",omitempty"`
	PostCutProofMS                       float64             `json:",omitempty"`
	SHA256                               string
	Epoch                                uint64
	OriginOpens                          int32
	Idle, StreamLimit                    int
	Negotiated                           bool
	Error                                string
}

func run(parent context.Context, body []byte, i, ms int, cut, h2, upload bool) (r result) {
	return runIdle(parent, body, i, ms, cut, h2, upload, 0, false, 0)
}

func runIdle(parent context.Context, body []byte, i, ms int, cut, h2, upload bool, idle int, signed bool, tolerance time.Duration) (r result) {
	r.PauseToleranceMS = float64(tolerance) / float64(time.Millisecond)
	r.Idle = idle
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	r.Trial = i
	r.RTT = ms
	r.Cut = cut
	r.H2Silent = h2
	r.Upload = upload
	var hits atomic.Int32
	origin := make(chan net.Conn, 1)
	server := session.NewServer(session.ServerConfig{Dial: func(_ context.Context, id, network, addr string) (net.Conn, error) {
		if addr == "idle.test:80" {
			a, b := net.Pipe()
			context.AfterFunc(ctx, func() { b.Close() })
			return a, nil
		}
		if hits.Add(1) != 1 {
			return nil, session.ErrRefused
		}
		a, b := net.Pipe()
		context.AfterFunc(ctx, func() { b.Close() })
		origin <- b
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
		var device *pipe.Device
		if signed {
			_, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				r.Error = err.Error()
				return
			}
			device = &pipe.Device{ID: "test", PrivateKey: priv}
		}
		a, closeA := delayedH2(server, "A", ms, &quiet, device)
		b, closeB := delayedH2(server, "B", ms, nil, device)
		defer closeA()
		defer closeB()
		paths = []session.Path{a, b}
	}
	// Observe successful WELCOME on B independently of buffered application
	// data. The event timestamp includes dispatch to the observer.
	switched := make(chan time.Time, 1)
	client, e := session.ConnectWith(ctx, paths, session.Options{
		PauseTolerance: tolerance,
		OnEvent: func(e session.PathSwitch) {
			if e.To == "B" && e.Epoch == 2 {
				select {
				case switched <- time.Now():
				default:
				}
			}
		},
	})
	if e != nil {
		r.Error = e.Error()
		return
	}
	defer client.Close()
	// Establish all neighbors before starting the timed transfer. They stay
	// open until session shutdown and do not send application bytes.
	if idle > 0 {
		ready := make(chan error, idle)
		for range idle {
			go func() {
				_, err := client.DialContext(ctx, "tcp", "idle.test:80")
				ready <- err
			}()
		}
		for range idle {
			if err := <-ready; err != nil {
				r.Error = err.Error()
				return
			}
		}
	}
	conn, e := client.DialContext(ctx, "tcp", "example.test:80")
	if e != nil {
		r.Error = e.Error()
		return
	}
	defer conn.Close()
	service := <-origin
	deadline, _ := ctx.Deadline()
	service.SetDeadline(deadline)
	conn.SetDeadline(deadline)
	src, dst := service, conn
	if upload {
		src, dst = conn, service
	}
	got := make([]byte, len(body))
	// FullMbps includes the download request (or first upload write) and
	// every byte at the receiver. Setup, hashing and the proof are excluded.
	request := time.Now()
	if !upload {
		if _, e = conn.Write([]byte{1}); e != nil {
			r.Error = e.Error()
			return
		}
		var req [1]byte
		if _, e = io.ReadFull(service, req[:]); e != nil || req[0] != 1 {
			r.Error = "download request failed"
			return
		}
	}
	sent := make(chan error, 1)
	go func() {
		n, err := src.Write(body)
		if err == nil && n != len(body) {
			err = io.ErrShortWrite
		}
		sent <- err
	}()
	var start, mid time.Time
	for _, end := range []int{64 << 10, len(body) / 2, len(body)/2 + (16 << 10), len(body) - (64 << 10), len(body)} {
		n, err := io.ReadFull(dst, got[r.Bytes:end])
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
				r.Next16KiBMS = float64(time.Since(mid)) / float64(time.Millisecond)
			}
		case len(body) - (64 << 10):
			if !cut {
				r.Mbps = float64((len(body)-(128<<10))*8) / time.Since(start).Seconds() / 1e6
			}
		}
	}
	elapsed := time.Since(request)
	r.TransferMS = float64(elapsed) / float64(time.Millisecond)
	r.FullMbps = float64(len(body)*8) / elapsed.Seconds() / 1e6
	if err := <-sent; err != nil {
		r.Error = err.Error()
		return
	}
	if cut {
		// The entire tail, including the first 16 KiB, may already be in
		// receive buffers. Prove a new byte crosses the replacement path.
		var proof [1]byte
		if _, err := src.Write([]byte{0xa5}); err != nil {
			r.Error = err.Error()
			return
		}
		if _, err := io.ReadFull(dst, proof[:]); err != nil || proof[0] != 0xa5 {
			r.Error = "post-cut probe failed"
			return
		}
		// The first 16 KiB can be buffered and take zero clock ticks.
		// This separate measurement includes the remaining payload.
		r.PostCutProofMS = float64(time.Since(mid)) / float64(time.Millisecond)
		// Record proof first so waiting for an asynchronous callback never
		// changes the application-visible timing.
		select {
		case at := <-switched:
			if !at.After(mid) {
				r.Error = "switch observed before cut"
				return
			}
			r.SwitchMS = float64(at.Sub(mid)) / float64(time.Millisecond)
		case <-ctx.Done():
			r.Error = ctx.Err().Error()
			return
		case <-time.After(time.Second):
			r.Error = "missing path B switch event for epoch 2"
			return
		}
	}
	digest := sha256.Sum256(got)
	r.SHA256 = fmt.Sprintf("%x", digest)
	r.OriginOpens = hits.Load()
	stats := client.Stats()
	r.SwitchCause = stats.LastSwitch.Cause
	r.RecoveryMS = float64(stats.LastSwitch.Recovery) / float64(time.Millisecond)
	r.Suspicions, r.Averted = stats.Suspicions, stats.AvertedSwitches
	r.Epoch = stats.Epoch
	r.ProtectedResume, r.DeviceAuthenticated = stats.ProtectedResume, stats.DeviceAuthenticated
	r.ResumeReuses = server.ResumeReuses()
	if r.ProtectedResume != h2 || r.DeviceAuthenticated != signed || r.ResumeReuses != 0 {
		r.Error = "authentication or resume invariant"
		return
	}
	r.StreamLimit, r.Negotiated = stats.StreamLimit, stats.Negotiated
	if digest != sha256.Sum256(body) || r.OriginOpens != 1 || stats.Streams != idle+1 ||
		!cut && (r.Epoch != 1 || stats.Path != "A") || cut && (r.Epoch != 2 || stats.Path != "B") {
		r.Error = "integrity or path invariant"
	}
	return
}
func main() {
	h2 := flag.Bool("h2", false, "use TLS/HTTP2 loopback with silent primary loss instead of a pipe close")
	rtt := flag.Int("rtt", 0, "single RTT in ms (0 runs the 50/100/200/300 ms matrix)")
	control := flag.Bool("control-only", false, "run only the uninterrupted transfer per RTT")
	upload := flag.Bool("upload", false, "send from the client to the origin instead of downloading")
	rounds := flag.Int("rounds", 3, "rounds per RTT")
	kib := flag.Int("kib", 512, "payload size in KiB")
	idle := flag.Int("idle", 0, "other idle TCP streams in the same session")
	tolerance := flag.Duration("pause-tolerance", 0, "minimum active probe wait, bounded by Stall (e.g. 900ms)")
	signed := flag.Bool("device", false, "use a local ephemeral Ed25519 device and require protected resumption with -h2")
	flag.Parse()
	if *tolerance < 0 || (*signed && !*h2) || *idle < 0 || *idle > 63 || *rounds < 1 || *rounds > 100 || *kib < 256 || *kib > 65536 || *rtt < 0 || *rtt > 1000 {
		flag.Usage()
		os.Exit(2)
	}
	body := make([]byte, *kib<<10)
	for i := range body {
		body[i] = byte(i*191 + (i >> 12))
	}
	failed := false
	rtts := []int{50, 100, 200, 300}
	if *rtt != 0 {
		rtts = []int{*rtt}
	}
	modes := 2
	if *control {
		modes = 1
	}
	for i := 1; i <= *rounds; i++ {
		var wg sync.WaitGroup
		rows := make([]result, len(rtts)*modes)
		for j, ms := range rtts {
			for k := range modes {
				cut := !*control && (k+i)%2 == 0
				wg.Go(func() {
					rows[j*modes+k] = runIdle(context.Background(), body, i, ms, cut, *h2, *upload, *idle, *signed, *tolerance)
				})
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
