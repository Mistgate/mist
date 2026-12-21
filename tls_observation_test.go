package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	prng "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Keep only byte counters and the five-byte TLS record header. Reads of
// the underlying TCP socket can split or combine records arbitrarily.
type f4Direction struct {
	Bytes, Records int
	header         [5]byte
	filled, left   int
}

func (d *f4Direction) observe(p []byte) {
	d.Bytes += len(p)
	for len(p) > 0 {
		if d.left != 0 {
			n := min(d.left, len(p))
			d.left -= n
			p = p[n:]
			if d.left == 0 {
				d.Records++
			}
			continue
		}
		n := copy(d.header[d.filled:], p)
		d.filled += n
		p = p[n:]
		if d.filled == len(d.header) {
			d.filled = 0
			d.left = int(binary.BigEndian.Uint16(d.header[3:]))
			if d.left == 0 {
				d.Records++
			}
		}
	}
}

func TestF4RecordSplits(t *testing.T) {
	wire := []byte{23, 3, 3, 0, 2, 1, 2, 23, 3, 3, 0, 0, 23, 3, 3, 0, 1, 7}
	for size := 1; size <= len(wire); size++ {
		var d f4Direction
		for i := 0; i < len(wire); i += size {
			d.observe(wire[i:min(len(wire), i+size)])
		}
		if d.Bytes != len(wire) || d.Records != 3 || d.filled != 0 || d.left != 0 {
			t.Fatal(size, d)
		}
	}
}

type f4Counts struct {
	Up, Down  f4Direction
	ElapsedMS int64 `json:",omitempty"`
}

func (c f4Counts) records() int { return c.Up.Records + c.Down.Records }

type f4Conn struct {
	net.Conn
	mu     sync.Mutex
	counts f4Counts
}

func (c *f4Conn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	c.counts.Up.observe(p[:n])
	c.mu.Unlock()
	return n, err
}
func (c *f4Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.counts.Down.observe(p[:n])
	c.mu.Unlock()
	return n, err
}

// One streaming POST, with an immediate response carrying the echoed bytes.
// Each client waits for an entire echo before submitting its next message.
func f4Echo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.ProtoMajor != 2 || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctrl := http.NewResponseController(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	if ctrl.Flush() != nil {
		return
	}
	buf := make([]byte, 16<<10)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			if _, e := w.Write(buf[:n]); e != nil || ctrl.Flush() != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func f4Observe(t *testing.T, srv *httptest.Server, device pipe.Device, chunks [][]byte, mist bool, interval time.Duration) f4Counts {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second+interval*time.Duration(len(chunks)))
	defer cancel()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	address := srv.Listener.Addr().(*net.TCPAddr)
	if !address.IP.IsLoopback() {
		t.Fatal("requires loopback")
	}
	var tapped atomic.Pointer[f4Conn]
	tr := &http.Transport{
		ForceAttemptHTTP2: true, DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != address.String() {
				return nil, session.ErrRefused
			}
			conn, err := new(net.Dialer).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			wrapped := &f4Conn{Conn: conn}
			if !tapped.CompareAndSwap(nil, wrapped) {
				conn.Close()
				return nil, session.ErrRefused
			}
			return wrapped, nil
		},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr}
	var reader io.Reader
	var writer io.Writer
	var client *session.Client
	if mist {
		c, err := NewDeviceClient(ctx, []string{srv.URL + "/mist/v1"}, device, hc)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		stream, err := c.DialContext(ctx, "tcp", "echo.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		reader, writer, client = stream, stream, c
	} else {
		body, sender := io.Pipe()
		defer sender.Close()
		defer body.Close()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/echo/v1", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept-Encoding", "identity")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Fatal(resp.Status)
		}
		reader, writer = resp.Body, sender
	}
	var tick <-chan time.Time
	start := time.Now()
	if interval > 0 {
		timer := time.NewTicker(interval)
		defer timer.Stop()
		tick = timer.C
	}
	for _, chunk := range chunks {
		if tick != nil {
			select {
			case <-tick:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		if n, err := writer.Write(chunk); err != nil || n != len(chunk) {
			t.Fatal(n, err)
		}
		got := make([]byte, len(chunk))
		if _, err := io.ReadFull(reader, got); err != nil || !bytes.Equal(got, chunk) {
			t.Fatal("echo mismatch", err)
		}
	}
	tap := tapped.Load()
	tap.mu.Lock()
	sample := tap.counts
	tap.mu.Unlock()
	if tick != nil {
		sample.ElapsedMS = time.Since(start).Milliseconds()
	}
	if client != nil {
		st := client.Stats()
		if st.Epoch != 1 || !st.DeviceAuthenticated || !st.ProtectedResume || !st.Connected {
			t.Fatal("unexpected session state")
		}
	}
	return sample
}

type f4Pair struct {
	Set                        string
	Trial, Exchanges, AppBytes int
	Post, Mist                 f4Counts
}

func f4Sample(t *testing.T, name string, n int, seed uint64, interval time.Duration) []f4Pair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := pipe.Device{ID: "test", PrivateKey: priv}
	exit := session.NewServer(session.ServerConfig{Dial: func(_ context.Context, _ string, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != "echo.test:443" {
			return nil, session.ErrRefused
		}
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}})
	defer exit.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/echo/v1", f4Echo)
	mux.Handle("/mist/v1", pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == device.ID }, exit.Serve))
	var handshakes atomic.Int32
	srv := pathServer(t, mux, &handshakes)
	defer srv.Close()
	rng := prng.New(prng.NewPCG(seed, 7))
	rows := make([]f4Pair, n)
	for i := range rows {
		row := &rows[i]
		row.Set, row.Trial, row.Exchanges = name, i+1, 16+rng.IntN(41)
		if interval > 0 {
			row.Exchanges = 600
		}
		chunks := make([][]byte, row.Exchanges)
		for j := range chunks {
			chunk := make([]byte, 1024+rng.IntN(2048))
			for k := range chunk {
				chunk[k] = byte(rng.Uint32())
			}
			chunks[j] = chunk
			row.AppBytes += len(chunk)
		}
		if rng.IntN(2) == 0 {
			row.Post = f4Observe(t, srv, device, chunks, false, interval)
			row.Mist = f4Observe(t, srv, device, chunks, true, interval)
		} else {
			row.Mist = f4Observe(t, srv, device, chunks, true, interval)
			row.Post = f4Observe(t, srv, device, chunks, false, interval)
		}
		data, err := json.Marshal(row)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("F4PAIR %s", data)
	}
	if handshakes.Load() != 2*int32(n) {
		t.Fatal("unexpected connection reuse or retry")
	}
	return rows
}

// MIST_F4_LOCAL=1 go test -count=1 -timeout=3m -v -run '^TestF4Loopback$' .
// One fixed feature. Fit before starting the held-out server. Do not select
// a winning threshold or tune protocol behavior on this synthetic sample.
func TestF4Loopback(t *testing.T) {
	if os.Getenv("MIST_F4_LOCAL") != "1" {
		t.Skip("set MIST_F4_LOCAL=1 for paired HTTP/2 loopback observations")
	}
	train := f4Sample(t, "train", 64, 41, 0)
	total := 0
	for _, p := range train {
		total += p.Post.records() + p.Mist.records()
	}
	cutoff := float64(total) / float64(2*len(train))
	holdout := f4Sample(t, "holdout", 128, 73, 0)
	var tp, fp int
	for _, p := range holdout {
		if float64(p.Post.records()) > cutoff {
			fp++
		}
		if float64(p.Mist.records()) > cutoff {
			tp++
		}
	}
	t.Logf("F4RESULT train=%d holdout=%d cutoff=%.4f TP=%d FN=%d FP=%d TN=%d", len(train), len(holdout), cutoff, tp, len(holdout)-tp, fp, len(holdout)-fp)
}

// Keep this much longer workload out of training and scoring.
func TestF4Long(t *testing.T) {
	if os.Getenv("MIST_F4_LONG") != "1" {
		t.Skip("set MIST_F4_LONG=1 for two 60-second streaming POSTs")
	}
	f4Sample(t, "long", 1, 97, 100*time.Millisecond)
}
