// Command mist-soak exercises both ends of Mist on loopback. Each device has
// its own HTTPS connection pool. No DNS, public addresses or VPN are involved.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mistgate/mist"
	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

const (
	target = "origin.example.test:443"
	ttl    = 20 * time.Second
)

type sample struct {
	Phase                                    string
	TLSBytes, IOCalls                        int64
	ProcessCPUMS                             float64
	ElapsedMS                                int64
	HeapAlloc, HeapInuse, StackInuse, Sys    uint64
	Goroutines, Sessions                     int
	TCPConnections, OpenOrigins, OriginDials int64
}

type transfer struct {
	Round                         string
	Device                        int
	Cut                           bool
	Bytes                         int64
	ElapsedMS, MidpointTo256KiBMS float64
	EpochBefore, EpochAfter       uint64
	SHA256                        string
	Error                         string
}

type report struct {
	Go, Platform               string
	Procs, Idle, Active, Limit int
	BytesPerFile               int64
	HoldMS, ResumeTTLMS        int64
	ExpectedSHA256             []string
	Samples                    []sample
	Transfers                  []transfer
	UnexpectedSessions         int
	Errors                     []string
}

type counters struct {
	sockets, origins, dials, bytes, calls atomic.Int64
	devices                               map[string]string
}

func testToken(id int) string { return "local-soak-only-" + strconv.Itoa(id) }

// Count TCP payload bytes at one endpoint only, including TLS and HTTP/2.
type meteredListener struct {
	net.Listener
	c *counters
}
type meteredConn struct {
	net.Conn
	c *counters
}

func (m meteredListener) Accept() (net.Conn, error) {
	c, err := m.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return meteredConn{c, m.c}, nil
}
func (m meteredConn) Read(p []byte) (int, error) {
	n, e := m.Conn.Read(p)
	m.c.bytes.Add(int64(n))
	m.c.calls.Add(1)
	return n, e
}
func (m meteredConn) Write(p []byte) (int, error) {
	n, e := m.Conn.Write(p)
	m.c.bytes.Add(int64(n))
	m.c.calls.Add(1)
	return n, e
}

// Each device receives a distinct deterministic byte sequence. The expected
// hashes are calculated independently before any downloads begin.
func source(id byte, size int64) io.Reader {
	return io.LimitReader(rand.NewChaCha8([32]byte{id}), size)
}

func (c *counters) dial(size int64) func(context.Context, string, string, string) (net.Conn, error) {
	return func(_ context.Context, principal, network, addr string) (net.Conn, error) {
		if _, ok := c.devices[principal]; !ok || network != "tcp" || addr != target {
			return nil, errors.New("unexpected test origin")
		}
		c.dials.Add(1)
		c.origins.Add(1)
		a, b := net.Pipe()
		go func() {
			defer c.origins.Add(-1)
			defer b.Close()
			var id [1]byte
			if _, err := io.ReadFull(b, id[:]); err != nil || principal != testToken(int(id[0])) {
				return
			}
			body := source(id[0], size)
			if _, err := io.CopyN(b, body, size/2); err != nil {
				return
			}
			// Do not generate any of the second half until the application
			// requests it. A negotiated window may exceed the whole file.
			var next [1]byte
			if _, err := io.ReadFull(b, next[:]); err == nil && next[0] == 1 {
				io.Copy(b, body)
			}
		}()
		return a, nil
	}
}

func (c *counters) listener(exit *session.Server) *httptest.Server {
	mux := http.NewServeMux()
	mux.Handle("/mist/v1", pipe.Handler(func(token string) (string, bool) {
		principal, ok := c.devices[token]
		return principal, ok
	}, exit.Serve))
	s := httptest.NewUnstartedServer(mux)
	s.EnableHTTP2 = true
	s.Listener = meteredListener{s.Listener, c}
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			c.sockets.Add(1)
		case http.StateClosed:
			c.sockets.Add(-1)
		}
	}
	s.StartTLS()
	return s
}

func (r *report) measure(ctx context.Context, hold time.Duration, cutFirst bool) {
	started := time.Now()
	// Each simulated account has a single authenticated session. Using
	// one account for all clients would exhaust its fair share of slots.
	c := counters{devices: make(map[string]string, r.Limit)}
	for i := range r.Limit {
		token := testToken(i)
		c.devices[token] = token
	}
	exit := session.NewServer(session.ServerConfig{
		Dial: c.dial(r.BytesPerFile), MaxSessions: r.Limit, PerPrincipal: 1, ResumeTTL: ttl,
	})
	// Only the measured device uses a. The other devices keep independent
	// connections on a peer listener even when the measured socket is cut.
	a, b, peers := c.listener(exit), c.listener(exit), c.listener(exit)
	defer a.Close()
	defer b.Close()
	defer peers.Close()
	defer exit.Close()
	snapshot := func(phase string) {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		r.Samples = append(r.Samples, sample{
			Phase: phase, TLSBytes: c.bytes.Load(), IOCalls: c.calls.Load(), ProcessCPUMS: cpuMS(), ElapsedMS: time.Since(started).Milliseconds(),
			HeapAlloc: m.HeapAlloc, HeapInuse: m.HeapInuse, StackInuse: m.StackInuse, Sys: m.Sys,
			Goroutines: runtime.NumGoroutine(), Sessions: len(exit.Counts()),
			TCPConnections: c.sockets.Load(), OpenOrigins: c.origins.Load(), OriginDials: c.dials.Load(),
		})
	}
	for i := range r.Active {
		h := sha256.New()
		io.Copy(h, source(byte(i), r.BytesPerFile))
		r.ExpectedSHA256 = append(r.ExpectedSHA256, hex.EncodeToString(h.Sum(nil)))
	}
	snapshot("before")
	var clients []*session.Client
	var transports []*http.Transport
	defer func() {
		// Emergency cleanup after a failed handshake or workload.
		for _, cl := range clients {
			cl.Close()
		}
		for _, tr := range transports {
			tr.CloseIdleConnections()
		}
	}()
	for i := range r.Limit {
		first := peers
		if i == 0 {
			first = a
		}
		tr := first.Client().Transport.(*http.Transport).Clone()
		tr.Proxy = nil
		transports = append(transports, tr)
		cl, err := mist.NewClient(ctx, []string{first.URL + "/mist/v1", b.URL + "/mist/v1"}, testToken(i), &http.Client{Transport: tr})
		if err != nil {
			r.Errors = append(r.Errors, "open session")
			snapshot("open_failed")
			return
		}
		clients = append(clients, cl)
		if len(clients) == r.Active {
			snapshot("active_ready")
		}
	}
	snapshot("all_ready")
	if c.sockets.Load() != int64(r.Limit) || len(exit.Counts()) != r.Limit {
		r.Errors = append(r.Errors, "independent session count")
	}
	select {
	case <-time.After(hold):
	case <-ctx.Done():
		r.Errors = append(r.Errors, "hold deadline")
		return
	}
	snapshot("after_idle")
	for _, cut := range []bool{cutFirst, !cutFirst} {
		phase := "control"
		if cut {
			phase = "cut"
		}
		// All requests wait on the same gate after the origin sockets open.
		ready, done := new(sync.WaitGroup), new(sync.WaitGroup)
		gate := make(chan struct{})
		batch := make([]transfer, r.Active)
		for i := range r.Active {
			ready.Add(1)
			done.Go(func() {
				batch[i] = download(ctx, clients[i], a, i, cut && i == 0, r.BytesPerFile, r.ExpectedSHA256[i], ready, gate)
				batch[i].Round = phase
			})
		}
		ready.Wait()
		snapshot(phase + "_open")
		close(gate)
		done.Wait()
		r.Transfers = append(r.Transfers, batch...)
		for _, x := range batch {
			if x.Error != "" {
				r.Errors = append(r.Errors, phase+" transfer")
			}
		}
		snapshot(phase + "_done")
	}
	for i, cl := range clients {
		s := cl.Stats()
		want := uint64(1)
		if i == 0 {
			want++
		}
		if !s.Connected || s.Epoch != want {
			r.UnexpectedSessions++
		}
	}
	if r.UnexpectedSessions != 0 || len(exit.Counts()) != r.Limit {
		r.Errors = append(r.Errors, "unexpected reconnect or disconnect")
	}
	if c.dials.Load() != int64(2*r.Active) {
		r.Errors = append(r.Errors, "origin dial count")
	}
	// Exercise normal client shutdown first. No context cancellation or
	// server shutdown may conceal state retained by a lost goodbye.
	var closing sync.WaitGroup
	workers := make(chan struct{}, 32)
	for _, cl := range clients {
		workers <- struct{}{}
		closing.Go(func() { cl.Close(); <-workers })
	}
	closing.Wait()
	clients = nil
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
	transports = nil
	snapshot("closed")
	time.Sleep(time.Second)
	snapshot("closed_1s")
	if len(exit.Counts()) != 0 {
		time.Sleep(ttl)
		snapshot("after_resume_ttl")
	}
	if len(exit.Counts()) != 0 || c.origins.Load() != 0 || c.sockets.Load() != 0 {
		r.Errors = append(r.Errors, "resources still open")
	}
	exit.Close()
	a.Close()
	b.Close()
	peers.Close()
	snapshot("stopped")
}

func download(ctx context.Context, cl *session.Client, a *httptest.Server, id int, cut bool, size int64, want string, ready *sync.WaitGroup, gate <-chan struct{}) (x transfer) {
	x.Device, x.Cut, x.EpochBefore = id, cut, cl.Stats().Epoch
	conn, err := cl.DialContext(ctx, "tcp", target)
	ready.Done()
	if err != nil {
		x.Error = "open stream"
		return
	}
	defer conn.Close()
	<-gate
	conn.SetDeadline(time.Now().Add(45 * time.Second))
	h := sha256.New()
	start := time.Now()
	defer func() {
		x.ElapsedMS = float64(time.Since(start)) / 1e6
		x.SHA256 = hex.EncodeToString(h.Sum(nil))
		x.EpochAfter = cl.Stats().Epoch
		x.validate(size, want)
	}()
	if _, err = conn.Write([]byte{byte(id)}); err != nil {
		x.Error = "request"
		return
	}
	x.Bytes, err = io.CopyN(h, conn, size/2)
	if err != nil {
		x.Error = "first half"
		return
	}
	mid := time.Now()
	if cut {
		a.CloseClientConnections()
	}
	// The same application barrier is used in the control and cut rounds.
	if _, err = conn.Write([]byte{1}); err != nil {
		x.Error = "request second half"
		return
	}
	n, err := io.CopyN(h, conn, 256<<10)
	x.Bytes += n
	if err != nil {
		x.Error = "after midpoint"
		return
	}
	x.MidpointTo256KiBMS = float64(time.Since(mid)) / 1e6
	n, err = io.Copy(h, io.LimitReader(conn, size-x.Bytes+1))
	x.Bytes += n
	if err != nil {
		x.Error = "final read"
	}
	return
}

func (x *transfer) validate(size int64, want string) {
	if x.Error != "" {
		return
	}
	expect := x.EpochBefore
	if x.Cut {
		expect++
	}
	switch {
	case x.Bytes != size:
		x.Error = "length mismatch"
	case x.SHA256 != want:
		x.Error = "sha256 mismatch"
	case x.EpochAfter != expect:
		x.Error = "wrong path epoch"
	}
}

func main() {
	idle := flag.Int("idle", 500, "idle sessions")
	active := flag.Int("active", 4, "concurrent downloads per round")
	mib := flag.Int("mib", 16, "MiB per download")
	hold := flag.Duration("hold", 15*time.Second, "idle observation period")
	cutFirst := flag.Bool("cut-first", false, "run the cut round before the control")
	flag.Parse()
	if *idle < 0 || *idle > 2000 || *active < 1 || *active > 32 || *mib < 1 || *mib > 128 || *hold < 0 || *hold > 10*time.Minute {
		flag.Usage()
		os.Exit(2)
	}
	runtime.GOMAXPROCS(1)
	r := report{
		Go: runtime.Version(), Platform: runtime.GOOS + "/" + runtime.GOARCH, Procs: runtime.GOMAXPROCS(0),
		Idle: *idle, Active: *active, Limit: *idle + *active, BytesPerFile: int64(*mib) << 20,
		HoldMS: hold.Milliseconds(), ResumeTTLMS: ttl.Milliseconds(), Errors: []string{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), *hold+3*time.Minute)
	r.measure(ctx, *hold, *cutFirst)
	cancel()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if enc.Encode(r) != nil || len(r.Errors) > 0 {
		os.Exit(1)
	}
}
