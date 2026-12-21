// Command mist-memory measures a dedicated Windows/amd64 exit worker.
// All traffic is local TLS 1.3 and HTTP/2. Only mock origins are available.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	prng "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/mistgate/mist"
	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

const maxDevices = 512

type report struct {
	Go                                        string
	ExitCommitLimit, ExitGoLimit, Procs       int
	Devices, Active, StreamsPerActive, Rounds int
	VerifiedFiles, VerifiedBytes              int
	TransferMS                                []float64
	Samples                                   []sample
}

func (r *report) run(ctx context.Context) error {
	devices := make([]pipe.Device, r.Devices)
	keys := make(map[string]ed25519.PublicKey)
	for i := range devices {
		id := strconv.Itoa(i)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		keys[id] = pub
		devices[i] = pipe.Device{ID: id, PrivateKey: priv}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-worker")
	cmd.Stderr = os.Stderr
	w, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	rd, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	send, recv := json.NewEncoder(w).Encode, json.NewDecoder(rd).Decode
	if err := send(keys); err != nil {
		return err
	}
	var ep endpoint
	if err := recv(&ep); err != nil {
		return fmt.Errorf("start exit worker: %w", err)
	}
	cert, err := x509.ParseCertificate(ep.Cert)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	hc := &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
	}}
	samplePhase := func(name string, sessions, origins, dials int) error {
		until := time.Now().Add(5 * time.Second)
		for {
			if err := send(name); err != nil {
				return err
			}
			var s sample
			if err := recv(&s); err != nil {
				return err
			}
			if s.Phase == name && s.Sessions == sessions && s.TLSConnections == int64(sessions) &&
				s.Origins == int64(origins) && s.Dials == int64(dials) {
				r.Samples = append(r.Samples, s)
				return nil
			}
			if time.Now().After(until) || name == "released" {
				return fmt.Errorf("unexpected worker state: %+v", s)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if err := samplePhase("before", 0, 0, 0); err != nil {
		return err
	}
	clients := make([]*session.Client, r.Devices)
	for i, d := range devices {
		c, err := mist.NewDeviceClient(ctx, []string{ep.URL}, d, hc)
		if err != nil {
			return fmt.Errorf("device %d: %w", i, err)
		}
		clients[i] = c
	}
	if err := samplePhase("ready", r.Devices, 0, 0); err != nil {
		return err
	}
	n := r.Active * r.StreamsPerActive
	for round := 1; round <= r.Rounds; round++ {
		if err := r.round(ctx, clients, round, func() error {
			return samplePhase(fmt.Sprintf("held_%d", round), r.Devices, n, n*round)
		}); err != nil {
			return fmt.Errorf("round %d: %w", round, err)
		}
		if err := samplePhase(fmt.Sprintf("drained_%d", round), r.Devices, 0, n*round); err != nil {
			return err
		}
		r.VerifiedFiles += n
		r.VerifiedBytes += n * bytesPerStream
	}
	for _, c := range clients {
		c.Close()
	}
	for _, phase := range []string{"closed", "live_after_gc", "released"} {
		if err := samplePhase(phase, 0, 0, r.VerifiedFiles); err != nil {
			return err
		}
	}
	return cmd.Wait()
}

func (r *report) round(ctx context.Context, clients []*session.Client, round int, held func() error) error {
	streams := make([]net.Conn, r.Active*r.StreamsPerActive)
	var wg sync.WaitGroup
	errs := make([]error, len(streams))
	for i := range streams {
		conn, err := clients[i%r.Active].DialContext(ctx, "tcp", origin)
		if err != nil {
			return err
		}
		streams[i] = conn
		if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
			return err
		}
		id := uint64(round*len(streams) + i)
		var seed [32]byte
		binary.BigEndian.PutUint64(seed[:], id)
		if _, err := conn.Write(seed[:]); err != nil {
			return err
		}
		if err := conn.(*session.Stream).CloseWrite(); err != nil {
			return err
		}
	}
	// Stop reading until every stream has opened and the data windows
	// have had time to fill. Verify cleanup before closing any client.
	time.Sleep(250 * time.Millisecond)
	if err := held(); err != nil {
		return err
	}
	for i, c := range clients {
		want := 0
		if i < r.Active {
			want = r.StreamsPerActive
		}
		if s := c.Stats(); s.Streams != want || want > 0 && s.Buffered == 0 {
			return fmt.Errorf("unexpected held stream count or no buffered data on device %d: %+v", i, s)
		}
	}
	// Report the active interval separately. Connection setup and the
	// artificial hold precede it. Reads, digest checks and close are timed.
	start := time.Now()
	for i, conn := range streams {
		wg.Go(func() {
			defer conn.Close()
			got, want := sha256.New(), sha256.New()
			n, err := io.Copy(got, io.LimitReader(conn, bytesPerStream+1))
			var seed [32]byte
			binary.BigEndian.PutUint64(seed[:], uint64(round*len(streams)+i))
			io.CopyN(want, prng.NewChaCha8(seed), bytesPerStream)
			if err != nil || n != bytesPerStream || !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
				errs[i] = fmt.Errorf("file %d read %d bytes, error %v or bad SHA-256", i, n, err)
			}
		})
	}
	wg.Wait()
	r.TransferMS = append(r.TransferMS, float64(time.Since(start))/float64(time.Millisecond))
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	until := time.Now().Add(5 * time.Second)
	for i, c := range clients {
		s := c.Stats()
		for s.Streams != 0 && time.Now().Before(until) {
			time.Sleep(10 * time.Millisecond)
			s = c.Stats()
		}
		if s.Streams != 0 || s.Buffered != 0 || s.Epoch != 1 || !s.ProtectedResume || !s.DeviceAuthenticated || !s.Connected {
			return fmt.Errorf("unexpected state after drain on device %d: %+v", i, s)
		}
	}
	return nil
}

func main() {
	runtime.GOMAXPROCS(procs)
	r := report{Go: runtime.Version(), ExitCommitLimit: hardCap, ExitGoLimit: softCap, Procs: procs}
	child := flag.Bool("worker", false, "run exit child on local stdio")
	flag.IntVar(&r.Devices, "devices", 64, "total authenticated sessions")
	flag.IntVar(&r.Active, "active", 8, "sessions downloading simultaneously")
	flag.IntVar(&r.StreamsPerActive, "streams", 16, "streams per active session (512 total max)")
	flag.IntVar(&r.Rounds, "rounds", 3, "download rounds")
	flag.Parse()
	if r.Devices < 1 || r.Devices > maxDevices || r.Active < 1 || r.Active > min(16, r.Devices) ||
		r.StreamsPerActive < 1 || r.StreamsPerActive > 64 || r.Active*r.StreamsPerActive > 512 || r.Rounds < 1 || r.Rounds > 10 {
		flag.Usage()
		os.Exit(2)
	}
	var err error
	if *child {
		err = worker()
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		err = r.run(ctx)
		cancel()
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(r)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
