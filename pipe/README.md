# Mist v1 HTTPS pipe

Each path uses one full-duplex HTTP/2 stream protected by TLS 1.3. The application
mounts `pipe.Handler` or `pipe.HandlerWithDevices` at a dedicated URL. Both peers need end-to-end TLS.
Terminate TLS at the server that authenticates the device and owns the session.
Use a distinct address or connection pool for each path that must survive a
failure of the other path's TCP connection.

The HTTP/2 handshake carries the following offers.

| Request and echo | Method on the authenticated stream |
| --- | --- |
| `Mist-Flow: window-v1` | `MistWindow() bool` |
| `Mist-Settings: tlv-v1` | `MistSettings() bool` |
| `Mist-Resume: proof-v1` | `MistResumeBinding() []byte` |
| `Mist-Auth: ed25519-v1` | `MistDevice() bool` |

Each offer and echo must have one exact value. Window and TLV negotiation
are independent. Protected resumption requires TLV support. Device signatures
require protected resumption. A window-only peer retains `window-v1`. A peer
without extensions uses the original 15 records and 128 KiB window.
Stream decorators must forward all four methods, including on replacement paths.
Keep the binding private. Each call returns a copy, or nil for a legacy path.

## Choosing the authentication mode

- `Dial` and `Handler` keep the existing bearer API. Two upgraded peers also
  enable protected resumption. A bearer credential still grants initial access.
- `DialDevice` requires `Device{ID, PrivateKey}` and the three mandatory echoes
  for the signed mode. It never falls back to sending a bearer credential.
- `HandlerWithDevices(authorize, lookup, serve)` looks up a registered Ed25519
  public key by device ID and passes the verified ID to `serve`. A nil
  `authorize` disables bearer authentication. During migration, only return
  bearer principals for devices still permitted to use that method.

The [session specification](../MIST-V1.md#подпись-устройства-и-защищённый-resume)
defines the exact messages. The server must terminate TLS itself. A TLS
terminating intermediary cannot forward a matching per-connection exporter.

## Wire contract

1. The client starts a streaming HTTPS POST with no Content-Length. It sets
   `Content-Type: application/vnd.mist.pipe.v1` and `Accept-Encoding: identity`.
   Credentials belong only in the body. The client disables cookies and redirects.
2. The server requires HTTP/2, ALPN `h2`, TLS 1.3 or later, and exactly that
   content type with no content encoding. Invalid requests receive HTTP 400.
   The server flushes HTTP 200 with the same content type and
   `Cache-Control: no-store` **before** reading the body. HTTP 200 only starts
   the handshake. Transparent middleware must preserve streaming, flushing
   and HTTP response deadlines.
3. Before writing any credential, the client checks TLS version, ALPN, the
   verified certificate chain, HTTP version, status and media type. Neither
   endpoint should log request bodies, response bodies, bindings or tokens.
4. The selected authentication mechanism determines the first body bytes.
   - Bearer mode sends a big-endian uint16 length and 1–4096 opaque bytes.
     The server replies with `00` on refusal or `01` and a fresh random
     32-byte nonce on success.
   - Device mode starts with a server challenge of `01` and a fresh random
     32-byte nonce flushed with HTTP 200. The client sends a uint16 length,
     1–4096 bytes of device ID and a 64-byte Ed25519 signature. It signs
     ASCII `mist-pipe-v1 auth`, then the 32-byte TLS exporter with label
     `EXPORTER-mist-auth` and nonce as context, then the length-prefixed ID.
     The server replies with a single byte, `01` on success or `00` on refusal.
   Both directions then carry session bytes without HTTP frame boundaries.
5. `ChannelBinding` returns the 32-byte output of the TLS exporter with label
   `EXPORTER-Mist-pipe-v1` and that nonce as context. Values differ between
   HTTP streams even on one TLS connection. Keep the output secret. Session
   code decides how to use this binding. The pipe alone does not prevent
   replay of a stolen bearer token.

The client budgets ten seconds for connection and authentication. The server
budgets ten seconds for handshake I/O once the request is received. The
authorization callback must be fast and bounded. A stream ends when either
side closes it, the request context is canceled, or the handler returns.
Closing interrupts pending I/O. Handle application half-close in session
frames. HTTP shutdown cannot preserve an unfinished session on its own.

`Dial` returns `ErrUnauthorized` for invalid local token length or a negative
acknowledgment, `ErrProtocol` for incompatible replies, or the original
transport or cancellation error. A caller must distinguish a rejected device
from an interrupted path. Use a client with HTTP/2 enabled, certificate
verification enabled and no whole-request timeout for long streams. Keep
the dial context alive through the lifetime of the stream. The synchronous
request pipe and the response writer apply backpressure without a separate
application queue. HTTP transport flow-control buffers still consume memory.

## Admission

For a public endpoint, share one `pipe.NewAdmission(pipe.AdmissionConfig{})`
across requests and use its `HandlerWithDevices` method. Pass a nil lookup
for bearer-only endpoints. The package-level handlers remain available to
callers with their own admission policy. Use a digest lookup such as
`sha256.Sum256` over the high-entropy bearer, or `subtle.ConstantTimeCompare`
on fixed-size values. Never log the input credential.

The shared gate bounds in-progress Mist authentication after TLS and charges
each attempt to the immediate socket peer. It ignores forwarded headers.
Multiple users behind one relay or NAT share this budget. Size it for those
bursts. A verified HTTP/2 response with status 429 returns `ErrBusy`, so the
client can retry. Successful streams release the pending slot before serving
the session. Bound sockets and TLS handshakes separately at the listener.
