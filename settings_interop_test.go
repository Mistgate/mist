package mist

import (
	"context"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mistgate/mist/session"
)

// Model a path whose HTTP/2 handshake confirmed both extensions. The pipe
// tests cover authentication and the header exchange separately.
type settingsPeerPath struct{ net.Conn }

func (settingsPeerPath) MistSettings() bool { return true }
func (settingsPeerPath) MistWindow() bool   { return true }

func TestSettingsPythonPeer(t *testing.T) {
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
		MaxStreams: 48,
		Dial: func(context.Context, string, string, string) (net.Conn, error) {
			return nil, session.ErrRefused
		},
	})
	defer svc.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			svc.Serve(ctx, "peer", settingsPeerPath{conn})
		}
		done <- err
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "-S", "testdata/settings_peer.py", port)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "settings peer OK" {
		t.Fatalf("Python settings peer: %v %s", err, out)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if live := svc.Counts(); len(live) != 0 {
		t.Fatalf("sessions after BYE: %v", live)
	}
}
