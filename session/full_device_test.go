package session

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// All sessions of one device, with 512 streams between them, may lose a common
// uplink.
// Keep B blocked until all sessions have detached, then exercise the entire
// OPEN/ACK replay burst without advancing the simulated clock.
func TestFullDeviceRecovery(t *testing.T) {
	for _, limit := range []int{DefaultMaxStreams, MaxStreamLimit} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) { fullDeviceRecovery(t, limit) })
	}
}

func fullDeviceRecovery(t *testing.T, limit int) {
	synctest.Test(t, func(t *testing.T) {
		var hits atomic.Int32
		srv := NewServer(ServerConfig{Stall: time.Hour, MaxStreams: limit, Dial: func(context.Context, string, string, string) (net.Conn, error) {
			hits.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		}})
		defer srv.Close()
		sessions := 512 / limit
		release := make(chan struct{})
		var clients []*Client
		var streams []net.Conn
		var links []net.Conn
		makePath := func(name string) Path {
			return Path{Name: name, Open: func(ctx context.Context) (io.ReadWriteCloser, error) {
				if name == "B" {
					select {
					case <-release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				a, b := net.Pipe()
				go srv.Serve(ctx, "device", settingsConn{b})
				return settingsConn{a}, nil
			}}
		}
		echoByte := func(conn net.Conn, value byte) {
			t.Helper()
			var b [1]byte
			if _, err := conn.Write([]byte{value}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != value {
				t.Fatalf("payload: %v", err)
			}
		}
		for i := range sessions {
			// Give a normal browser startup enough time to replenish its dial budget.
			if i > 0 {
				time.Sleep(4 * time.Second)
			}
			c, err := ConnectWith(t.Context(), []Path{makePath("A"), makePath("B")}, Options{Stall: time.Hour, MaxStreams: limit})
			if err != nil {
				t.Fatal(err)
			}
			clients = append(clients, c)
			defer c.Close()
			c.st.mu.Lock()
			links = append(links, c.st.link.ReadWriteCloser.(settingsConn).Conn)
			c.st.mu.Unlock()
			for j := range limit {
				conn, err := c.DialContext(t.Context(), "tcp", "echo.test:443")
				if err != nil {
					t.Fatalf("open %d/%d: %v", i, j, err)
				}
				echoByte(conn, byte(j))
				streams = append(streams, conn)
			}
		}
		synctest.Wait()
		for _, l := range links {
			l.Close()
		}
		synctest.Wait()
		if n := srv.Counts()["device"]; n != sessions {
			t.Fatalf("retained %d sessions", n)
		}
		close(release)
		synctest.Wait()
		for _, c := range clients {
			if st := c.Stats(); !st.Connected || st.Path != "B" || st.Epoch != 2 || st.Streams != limit {
				t.Fatalf("resume: %+v", st)
			}
		}
		for i, conn := range streams {
			echoByte(conn, byte(i))
		}
		if hits.Load() != 512 {
			t.Fatalf("origin dials %d", hits.Load())
		}
		for _, c := range clients {
			c.Close()
		}
		synctest.Wait()
		if len(srv.Counts()) != 0 {
			t.Fatal("BYE did not release all sessions")
		}
	})
}
