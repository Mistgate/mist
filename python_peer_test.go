package mist

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Go transports a byte stream over verified HTTP/2. Only the test peer
// receives exporter outputs, via private stdin. It generates every signed
// request, parses the replies and drives recovery independently of Go.
func TestF1PythonPeer(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
	}
	if err != nil {
		t.Skip("Python 3 unavailable")
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil && runtime.GOOS == "windows" {
		// Git for Windows ships openssl even when only git is on PATH.
		if git, e := exec.LookPath("git"); e == nil {
			openssl, err = exec.LookPath(filepath.Join(filepath.Dir(git), "..", "mingw64", "bin", "openssl.exe"))
		}
	}
	if err != nil {
		t.Skip("OpenSSL 3 unavailable for independent Ed25519 signatures")
	}

	seed := sha256.Sum256([]byte("Mist F1 public test fixture: device"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	digest := sha256.Sum256(pub)
	principal := hex.EncodeToString(digest[:])
	var dials atomic.Int32
	svc := session.NewServer(session.ServerConfig{
		MaxSessions: 1, MaxStreams: 48,
		Dial: func(_ context.Context, id, network, target string) (net.Conn, error) {
			if id != principal || network != "tcp" || target != "example.org:443" || dials.Add(1) != 1 {
				return nil, session.ErrRefused
			}
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		},
	})
	defer svc.Close()
	srv := httptest.NewUnstartedServer(pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == principal }, svc.Serve))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-S", "-B", "testdata/f1_peer.py", "--openssl", openssl, "--live")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	bridgeErr := f1Transport(ctx, srv, out, in)
	in.Close()
	if bridgeErr != nil {
		cancel()
	}
	if err = cmd.Wait(); err != nil || bridgeErr != nil {
		t.Fatalf("F1 transport: %v, Python: %v %s", bridgeErr, err, stderr.String())
	}
	if dials.Load() != 1 || len(svc.Counts()) != 0 || svc.ResumeReuses() != 0 {
		t.Fatal("origin count, BYE cleanup or token accounting mismatch")
	}
}

// Test-only stdio: O opens a new path and drops the previous one; R/W
// copy a u16 count of bytes. No Mist frame or session parser is used.
func f1Transport(ctx context.Context, srv *httptest.Server, from io.Reader, to io.Writer) error {
	var op [1]byte
	if _, err := io.ReadFull(from, op[:]); err != nil || op[0] != 'O' {
		return fmt.Errorf("expected initial stream")
	}
	for path := 1; path <= 3; path++ {
		if err := f1Stream(ctx, srv, from, to, path == 3); err != nil {
			return fmt.Errorf("path %d: %w", path, err)
		}
	}
	return nil
}

func f1Stream(ctx context.Context, srv *httptest.Server, from io.Reader, to io.Writer, last bool) error {
	path, cancel := context.WithCancel(ctx)
	body, send := io.Pipe()
	defer send.Close()
	defer cancel()
	req, err := http.NewRequestWithContext(path, "POST", srv.URL, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/vnd.mist.pipe.v1")
	req.Header.Set("Mist-Auth", "ed25519-v1")
	req.Header.Set("Mist-Settings", "tlv-v1")
	req.Header.Set("Mist-Flow", "window-v1")
	req.Header.Set("Mist-Resume", "proof-v1")
	resp, err := srv.Client().Do(req)
	if err != nil {
		return err
	}
	reply := resp.Body
	defer reply.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		return fmt.Errorf("invalid HTTPS response")
	}
	for _, name := range []string{"Mist-Auth", "Mist-Settings", "Mist-Flow", "Mist-Resume"} {
		if len(resp.Header.Values(name)) != 1 || resp.Header.Get(name) != req.Header.Get(name) {
			return fmt.Errorf("unconfirmed %s", name)
		}
	}
	challenge := make([]byte, 33)
	if _, err = io.ReadFull(reply, challenge); err != nil {
		return err
	}
	for _, label := range []string{"EXPORTER-mist-auth", "EXPORTER-Mist-pipe-v1"} {
		binding, err := resp.TLS.ExportKeyingMaterial(label, challenge[1:33], 32)
		if err != nil {
			return err
		}
		challenge = append(challenge, binding...)
	}
	if _, err = to.Write(challenge); err != nil {
		return err
	}

	for {
		var op [1]byte
		_, err := io.ReadFull(from, op[:])
		if err == io.EOF && last {
			if _, err = io.ReadFull(reply, op[:]); err != io.EOF {
				return fmt.Errorf("expected EOF after BYE, got %v", err)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if op[0] == 'O' && !last {
			return nil
		}
		var n uint16
		if err = binary.Read(from, binary.BigEndian, &n); err != nil {
			return err
		}
		switch op[0] {
		case 'W':
			_, err = io.CopyN(send, from, int64(n))
		case 'R':
			_, err = io.CopyN(to, reply, int64(n))
		default:
			return fmt.Errorf("invalid transport command")
		}
		if err != nil {
			return err
		}
	}
}
