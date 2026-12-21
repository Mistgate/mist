package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/mistgate/mist/frame"
)

func TestServerWrappedPathError(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		want  int
	}{
		{"wrapped protocol error", frame.ErrFrame, 0},
		{"interrupted path", io.ErrUnexpectedEOF, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := NewServer(ServerConfig{Dial: dial})
			defer srv.Close()
			var request, reply bytes.Buffer
			if err := frame.Write(&request, frame.Record{Kind: frame.Start, Epoch: 1, Body: make([]byte, 32)}); err != nil {
				t.Fatal(err)
			}
			// Fail the first read after a successful START/WELCOME.
			failure := iotest.ErrReader(fmt.Errorf("path read: %w", tc.cause))
			path := struct {
				io.ReadCloser
				io.Writer
			}{io.NopCloser(io.MultiReader(&request, failure)), &reply}
			srv.Serve(t.Context(), "owner", path)
			if r, err := frame.Read(&reply); err != nil || r.Kind != frame.Welcome {
				t.Fatalf("handshake: %v, %v", r, err)
			}
			if got := srv.Counts()["owner"]; got != tc.want {
				t.Fatalf("resumable sessions after %v: got %d, want %d", tc.cause, got, tc.want)
			}
		})
	}
}

type halfCloseConn struct {
	net.Conn
	err error
}

func (c halfCloseConn) CloseWrite() error { return c.err }

func TestServerHalfClose(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		reset bool
	}{
		{"no CloseWrite", nil, false},
		{"unsupported", fmt.Errorf("adapter: %w", errors.ErrUnsupported), false},
		{"origin failed", net.ErrClosed, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer peer.Close()
				if tc.err != nil {
					conn = halfCloseConn{conn, tc.err}
				}
				srv := NewServer(ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
					return conn, nil
				}})
				defer srv.Close()
				c, err := Connect(t.Context(), []Path{testPath(srv, "owner")})
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				st, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
				if err != nil {
					t.Fatal(err)
				}
				defer st.Close()
				if err := st.(*Stream).CloseWrite(); err != nil {
					t.Fatal(err)
				}
				// Wait for the upload pump to finish before sending the reply.
				synctest.Wait()
				if tc.reset {
					if _, err := st.Read(make([]byte, 1)); !errors.Is(err, ErrOrigin) {
						t.Fatalf("expected origin reset, got %v", err)
					}
					return
				}
				if _, err := io.WriteString(peer, "late reply"); err != nil {
					t.Fatalf("origin reply interrupted after client FIN: %v", err)
				}
				peer.Close()
				if got, err := io.ReadAll(st); err != nil || string(got) != "late reply" {
					t.Fatalf("read after FIN: %q, %v", got, err)
				}
			})
		})
	}
}

func TestMaxAgeSurvivesResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := NewServer(ServerConfig{Dial: dial, MaxAge: 2 * time.Second})
		defer srv.Close()
		p := testPath(srv, "owner")
		var first io.ReadWriteCloser
		a := Path{Name: "A", Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
			conn, err := p.Open(ctx)
			first = conn
			return conn, err
		}}
		start := time.Now()
		c, err := Connect(t.Context(), []Path{a, p})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		time.Sleep(time.Second)
		first.Close()
		synctest.Wait()
		if st := c.Stats(); !st.Connected || st.Epoch != 2 {
			t.Fatalf("expected RESUME before expiry, got %+v", st)
		}
		<-c.Done()
		if elapsed := time.Since(start); elapsed != 2*time.Second || len(srv.Counts()) != 0 {
			t.Fatalf("elapsed=%v sessions=%v", elapsed, srv.Counts())
		}
		if _, err := c.DialContext(t.Context(), "tcp", "echo.test:443"); !errors.Is(err, ErrExpired) {
			t.Fatalf("expected ErrExpired after MaxAge, got %v", err)
		}
	})
}
