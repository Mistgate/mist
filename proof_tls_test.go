package mist

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mistgate/mist/frame"
	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// Pause the legitimate RESUME before it reaches the exit. A stale-epoch
// check alone cannot make this test pass, since the epoch is still new.
type delayedResume struct {
	devicePath
	check func([]byte) error
}

func (p delayedResume) Write(b []byte) (int, error) {
	if len(b) >= frame.Header && b[1] == byte(frame.Resume) {
		if err := p.check(b); err != nil {
			return 0, err
		}
	}
	return p.devicePath.Write(b)
}

func TestProtectedResumeIsBoundToTLSPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := pipe.Device{ID: "test", PrivateKey: priv}
	exit := session.NewServer(session.ServerConfig{Dial: func(context.Context, string, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() { defer b.Close(); io.Copy(b, b) }()
		return a, nil
	}})
	defer exit.Close()
	host := httptest.NewUnstartedServer(pipe.HandlerWithDevices(nil, func(id string) (ed25519.PublicKey, bool) { return pub, id == device.ID }, exit.Serve))
	host.EnableHTTP2 = true
	host.StartTLS()
	defer host.Close()
	dial := func(c context.Context) (io.ReadWriteCloser, error) {
		tr := host.Client().Transport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.ForceAttemptHTTP2 = true
		context.AfterFunc(c, tr.CloseIdleConnections)
		return pipe.DialDevice(c, &http.Client{Transport: tr}, host.URL+"/mist/v1", device)
	}
	checked := make(chan error, 1)
	verify := func(b []byte) (err error) {
		defer func() {
			select {
			case checked <- err:
			default:
			}
		}()
		other, err := dial(ctx)
		if err != nil {
			return err
		}
		defer other.Close()
		if _, err = other.Write(b); err != nil {
			return err
		}
		reply, err := (frame.Codec{Settings: true}).Read(other)
		if err != nil {
			return err
		}
		if reply.Kind != frame.Reject || reply.Pos != frame.Expired || reply.Epoch != 2 {
			return errors.New("duplicate accepted or revealed a different reason")
		}
		return nil
	}
	var first io.ReadWriteCloser
	paths := []session.Path{
		{Name: "A", Open: func(c context.Context) (io.ReadWriteCloser, error) {
			p, e := dial(c)
			first = p
			return p, e
		}},
		{Name: "B", Open: func(c context.Context) (io.ReadWriteCloser, error) {
			p, e := dial(c)
			if e != nil {
				return nil, e
			}
			return delayedResume{p.(devicePath), verify}, nil
		}},
	}
	client, err := session.Connect(ctx, paths)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn, err := client.DialContext(ctx, "tcp", "echo.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	first.Close()
	select {
	case err := <-checked:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := conn.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	var echo [2]byte
	if _, err := io.ReadFull(conn, echo[:]); err != nil || string(echo[:]) != "ok" {
		t.Fatalf("original session: %v", err)
	}
	if st := client.Stats(); st.Path != "B" || st.Epoch != 2 || !st.ProtectedResume || !st.DeviceAuthenticated || exit.ResumeReuses() != 0 {
		t.Fatalf("legitimate path was disrupted: %+v", st)
	}
}
