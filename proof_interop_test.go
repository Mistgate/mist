package mist

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mistgate/mist/session"
)

// Model three pre-authenticated paths with distinct, public fixture bindings.
// The pipe tests exercise real TLS and device signatures separately.
type proofPeerPath struct {
	net.Conn
	fixture byte
}

func (proofPeerPath) MistWindow() bool   { return true }
func (proofPeerPath) MistSettings() bool { return true }
func (proofPeerPath) MistDevice() bool   { return true }
func (p proofPeerPath) MistResumeBinding() []byte {
	return bytes.Repeat([]byte{p.fixture}, 32)
}

func TestProofPythonPeer(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
	}
	if err != nil {
		t.Skip("Python 3 unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	svc := session.NewServer(session.ServerConfig{
		Dial: func(context.Context, string, string, string) (net.Conn, error) {
			return nil, session.ErrRefused
		},
	})
	defer svc.Close()
	done := make(chan error, 1)
	go func() {
		for _, fixture := range []byte("ABC") {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			svc.Serve(ctx, "test-device", proofPeerPath{conn, fixture})
		}
		done <- nil
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "-S", "testdata/proof_peer.py", port)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "proof peer OK" {
		t.Fatalf("Python proof peer: %v %s", err, out)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if len(svc.Counts()) != 0 || svc.ResumeReuses() != 0 {
		t.Fatal("expected clean BYE and no token reuse")
	}
}
