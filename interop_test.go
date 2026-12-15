package mist

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.mistgate.app/mistgate/mist/frame"
	"git.mistgate.app/mistgate/mist/session"
)

// The same corpus is read independently by the standard-library Python peer.
func TestV1WireVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/v1_frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []struct {
		Name, Body, Wire string
		Kind             frame.Kind
		ID               uint32
		Epoch, Pos       uint64
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus) != int(frame.Bye) {
		t.Fatalf("incomplete v1 corpus: %d", len(corpus))
	}
	for i, v := range corpus {
		t.Run(v.Name, func(t *testing.T) {
			body, err := hex.DecodeString(v.Body)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := hex.DecodeString(v.Wire)
			if err != nil {
				t.Fatal(err)
			}
			r := frame.Record{Kind: v.Kind, Epoch: v.Epoch, ID: v.ID, Pos: v.Pos, Body: body}
			var out bytes.Buffer
			if err := frame.Write(&out, r); err != nil || !bytes.Equal(out.Bytes(), wire) || int(v.Kind) != i+1 {
				t.Fatalf("encode: %x %v", out.Bytes(), err)
			}
			in := bytes.NewReader(wire)
			got, err := frame.Read(in)
			if err != nil || in.Len() != 0 || got.Kind != r.Kind || got.ID != r.ID || got.Epoch != r.Epoch || got.Pos != r.Pos || !bytes.Equal(got.Body, r.Body) {
				t.Fatalf("decode: %#v %v", got, err)
			}
		})
	}
}

// Exercise session.Serve directly. Both endpoints are local test listeners.
// TLS authentication and HTTP/2 belong to the separate transport tests.
func TestV1PythonPeer(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		python, err = exec.LookPath("python3")
	}
	if err != nil {
		t.Skip("Python 3 unavailable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	listen := func() *net.TCPListener {
		ln, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { ln.Close() })
		if e := ln.SetDeadline(deadline); e != nil {
			t.Fatal(e)
		}
		return ln
	}
	paths, origin := listen(), listen()
	var dials, up, down atomic.Int64
	svc := session.NewServer(session.ServerConfig{
		Dial: func(ctx context.Context, id, network, target string) (net.Conn, error) {
			if id != "peer" || network != "tcp" || target != "example.org:443" || dials.Add(1) != 1 {
				return nil, session.ErrRefused
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", origin.Addr().String())
		},
		Traffic: func(_ string, u, d int64) { up.Add(u); down.Add(d) },
	})
	defer svc.Close()
	echo := make(chan error, 1)
	go func() {
		echo <- func() error {
			conn, e := origin.AcceptTCP()
			if e != nil {
				return e
			}
			defer conn.Close()
			if e := conn.SetDeadline(deadline); e != nil {
				return e
			}
			// Wait for EOF, not a byte count. One extra byte catches a replay.
			got, e := io.ReadAll(io.LimitReader(conn, 46))
			want := make([]byte, 42)
			for i := range want {
				want[i] = byte(i)
			}
			if e != nil || !bytes.Equal(got, append(want, "abc"...)) {
				return fmt.Errorf("origin received %x, err %v", got, e)
			}
			if _, e := conn.Write(got); e != nil {
				return e
			}
			return conn.CloseWrite()
		}()
	}()
	served := make(chan error, 1)
	go func() {
		// Full path loss between attempts. RESUME after BYE must be rejected.
		for range 4 {
			conn, e := paths.AcceptTCP()
			if e != nil {
				served <- e
				return
			}
			svc.Serve(ctx, "peer", conn)
		}
		served <- nil
	}()
	port := strconv.Itoa(paths.Addr().(*net.TCPAddr).Port)
	cmd := exec.CommandContext(ctx, python, "-I", "-B", "-S", "testdata/v1_peer.py", port)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "v1 peer OK" {
		t.Fatalf("Python peer: %v %s", err, out)
	}
	for _, done := range []chan error{echo, served} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if dials.Load() != 1 || up.Load() != 45 || down.Load() != 45 || len(svc.Counts()) != 0 {
		t.Fatalf("dials=%d up=%d down=%d sessions=%v", dials.Load(), up.Load(), down.Load(), svc.Counts())
	}
}
