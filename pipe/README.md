# Mist v1 HTTPS pipe

Each path uses one full-duplex HTTP/2 stream protected by TLS 1.3. The application
mounts `pipe.Handler` at a dedicated URL. Both peers need end-to-end TLS.
Terminate TLS at the server that authenticates the device and owns the session.
Use a distinct address or connection pool for each path that must survive a
failure of the other path's TCP connection.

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
   verified certificate chain, HTTP version, status and media type. It sends a
   big-endian uint16 length followed by 1–4096 opaque bytes. The device token
   is a bearer secret. Neither endpoint should log request bodies.
4. The server looks up the token with the supplied authorization callback. A
   rejected token, empty principal or malformed length receives byte `00`
   and ends the stream. Success receives byte `01` followed by a fresh random
   32-byte nonce. Both directions then carry raw session bytes. Boundaries
   of HTTP DATA frames have no application meaning.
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
