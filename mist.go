// Package mist wires the v1 session engine to verified HTTPS endpoints.
package mist

import (
	"context"
	"crypto/tls"
	"errors"
	"git.mistgate.app/mistgate/mist/pipe"
	"git.mistgate.app/mistgate/mist/session"
	"io"
	"net/http"
	"net/url"
)

func NewClient(ctx context.Context, urls []string, credential string, hc *http.Client) (*session.Client, error) {
	var paths []session.Path
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || u.Path != "/mist/v1" {
			return nil, pipe.ErrProtocol
		}
		paths = append(paths, session.Path{Name: u.Host, Open: func(c context.Context) (io.ReadWriteCloser, error) {
			channel, err := pipe.Dial(c, hc, raw, credential)
			var invalid *tls.CertificateVerificationError
			if errors.As(err, &invalid) || errors.Is(err, pipe.ErrUnauthorized) || errors.Is(err, pipe.ErrProtocol) {
				return nil, errors.Join(session.ErrRefused, err)
			}
			return channel, err
		}})
	}
	return session.Connect(ctx, paths)
}
