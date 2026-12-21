package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"syscall"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

const (
	softCap        = 768 << 20
	origin         = "origin.test:443"
	bytesPerStream = 2 << 20
	procs          = 2
)

type endpoint struct {
	URL  string
	Cert []byte
}

type sample struct {
	Phase string
	memory
	Heap, Stack, TotalAlloc        uint64
	Goroutines, Sessions           int
	TLSConnections, Origins, Dials int64
}

// The exit owns the pipe origins and streaming payload generators too.
// Neither test fixtures nor the client allocate an entire response at once.
func worker() error {
	job, err := limitWorker()
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(job)
	debug.SetMemoryLimit(softCap)
	if _, err := readMemory(job); err != nil {
		return err
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var keys map[string]ed25519.PublicKey
	if err := in.Decode(&keys); err != nil {
		return err
	}
	if len(keys) < 1 || len(keys) > maxDevices {
		return fmt.Errorf("bad device count")
	}
	var tlsCount, origins, dials atomic.Int64
	exit := session.NewServer(session.ServerConfig{
		MaxSessions: len(keys),
		Dial: func(_ context.Context, _ string, network, address string) (net.Conn, error) {
			if network != "tcp" || address != origin {
				return nil, session.ErrRefused
			}
			local, remote := net.Pipe()
			origins.Add(1)
			dials.Add(1)
			go func() {
				defer origins.Add(-1)
				defer remote.Close()
				var seed [32]byte
				if _, err := io.ReadFull(remote, seed[:]); err == nil {
					io.CopyN(remote, rand.NewChaCha8(seed), bytesPerStream)
				}
			}()
			return local, nil
		},
	})
	lookup := func(id string) (ed25519.PublicKey, bool) { k, ok := keys[id]; return k, ok }
	srv := httptest.NewUnstartedServer(pipe.HandlerWithDevices(nil, lookup, exit.Serve))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			tlsCount.Add(1)
		case http.StateClosed:
			tlsCount.Add(-1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	defer exit.Close()
	if err := out.Encode(endpoint{srv.URL + "/mist/v1", srv.Certificate().Raw}); err != nil {
		return err
	}
	for {
		var phase string
		if err := in.Decode(&phase); err != nil {
			return err
		}
		switch phase {
		case "before", "ready", "live_after_gc":
			runtime.GC()
		case "released":
			debug.FreeOSMemory()
		}
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		m, err := readMemory(job)
		if err != nil {
			return err
		}
		s := sample{
			Phase: phase, memory: m,
			Heap: stats.HeapAlloc, Stack: stats.StackInuse, TotalAlloc: stats.TotalAlloc,
			Sessions: len(exit.Counts()), Goroutines: runtime.NumGoroutine(),
			TLSConnections: tlsCount.Load(), Origins: origins.Load(), Dials: dials.Load(),
		}
		if err := out.Encode(s); err != nil {
			return err
		}
		if phase == "released" {
			return nil
		}
	}
}
