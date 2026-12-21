// Package mist wires the v1 session engine to verified HTTPS endpoints.
package mist

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/mistgate/mist/pipe"
	"github.com/mistgate/mist/session"
)

// NewClient treats hc's *http.Transport as a template. Each path opening,
// including a return to the same URL, uses its own HTTP/2 connection pool.
// One client shares its TLS handshake budget across all paths and retries.
// The default is six starts per (server name, peer IP) in five seconds.
// For custom TLS dialers the peer is known only by the requested hostname.
// A nil client or transport uses the corresponding net/http default.
// hc.Timeout is ignored: a path is one request that lives as long as the session.
// For other RoundTrippers, supply independent session.Path openers to
// session.Connect instead of sharing an opaque connection pool.
func NewClient(ctx context.Context, urls []string, credential string, hc *http.Client) (*session.Client, error) {
	return NewClientWithOptions(ctx, urls, credential, hc, session.Options{})
}

// NewClientWithOptions uses the same isolated HTTPS transport as NewClient
// and lets the caller limit streams and configure recovery timings.
func NewClientWithOptions(ctx context.Context, urls []string, credential string, hc *http.Client, opts session.Options) (*session.Client, error) {
	return newClient(ctx, urls, hc, opts, func(c context.Context, client *http.Client, url string) (io.ReadWriteCloser, error) {
		return pipe.Dial(c, client, url, credential)
	})
}

// NewDeviceClient requires verified end-to-end TLS, device authentication
// and protected session resumption on every path. There is no bearer fallback.
func NewDeviceClient(ctx context.Context, urls []string, device pipe.Device, hc *http.Client) (*session.Client, error) {
	return NewDeviceClientWithOptions(ctx, urls, device, hc, session.Options{})
}

// NewDeviceClientWithOptions snapshots the key for all subsequent path opens.
func NewDeviceClientWithOptions(ctx context.Context, urls []string, device pipe.Device, hc *http.Client, opts session.Options) (*session.Client, error) {
	device.PrivateKey = slices.Clone(device.PrivateKey)
	return newClient(ctx, urls, hc, opts, func(c context.Context, client *http.Client, url string) (io.ReadWriteCloser, error) {
		return pipe.DialDevice(c, client, url, device)
	})
}

type openPath func(context.Context, *http.Client, string) (io.ReadWriteCloser, error)

func newClient(ctx context.Context, urls []string, hc *http.Client, opts session.Options, open openPath) (*session.Client, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	rt := hc.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	template, ok := rt.(*http.Transport)
	if !ok || template == nil {
		return nil, fmt.Errorf("mist: cannot isolate connection pools for %T: %w", rt, errors.ErrUnsupported)
	}
	budget := newHandshakeBudget(opts)
	var paths []session.Path
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Path != "/mist/v1" {
			return nil, pipe.ErrProtocol
		}
		paths = append(paths, session.Path{Name: u.Host, Open: func(c context.Context) (io.ReadWriteCloser, error) {
			tr := pathTransport(template)
			budget.install(c, tr, u.Hostname())
			channel, err := open(c, &http.Client{Transport: tr}, raw)
			if err == nil {
				// The path context spans the session handshake and the live link.
				context.AfterFunc(c, tr.CloseIdleConnections)
				return channel, nil
			}
			tr.CloseIdleConnections()
			var invalid *tls.CertificateVerificationError
			if errors.As(err, &invalid) || errors.Is(err, pipe.ErrProtocol) {
				// Each alternate must independently pass TLS and HTTP/2 checks.
				return nil, errors.Join(session.ErrPathRejected, err)
			}
			if errors.Is(err, pipe.ErrUnauthorized) {
				return nil, errors.Join(session.ErrRefused, err)
			}
			return nil, err
		}})
	}
	return session.ConnectWith(ctx, paths, opts)
}

func pathTransport(template *http.Transport) *http.Transport {
	tr := template.Clone()
	// Clone initializes HTTP/2 on a zero Transport and copies its new TLS
	// config. The clone's own custom dial hook must not turn HTTP/2 off.
	if tr.Protocols == nil && tr.TLSNextProto == nil && template.TLSNextProto["h2"] != nil {
		tr.ForceAttemptHTTP2 = true
	}
	// Each Mist path is one long-lived POST. Its HTTP/2 stream can still
	// be active when CloseIdleConnections runs during cancellation.
	tr.DisableKeepAlives = true
	if tr.HTTP2 == nil {
		tr.HTTP2 = &http.HTTP2Config{}
	}
	if tr.HTTP2.SendPingTimeout == 0 {
		// Backstop for a silent HTTP/2 peer. Mist handles active stalls sooner.
		tr.HTTP2.SendPingTimeout = 30 * time.Second
	}
	// A blocked connection write can hold HTTP/2's writer lock even after
	// a request is canceled. Bound the wait on this private transport.
	if tr.HTTP2.WriteByteTimeout == 0 {
		tr.HTTP2.WriteByteTimeout = 3 * time.Second
	}
	return tr
}
