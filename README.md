<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <img alt="Mist" src="docs/brand/lockup-light.svg" height="72">
  </picture>
</p>

<p align="center">An experimental session layer in Go. It keeps open TCP streams alive when the network path to the same exit changes.</p>

<p align="center">
  <a href="https://github.com/Mistgate/mist/actions/workflows/alpha.yml"><img alt="Validate" src="https://github.com/Mistgate/mist/actions/workflows/alpha.yml/badge.svg"></a>
  <a href="#status"><img alt="Status: RC2, experiment" src="https://img.shields.io/badge/status-RC2%2C%20experiment-orange"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
</p>

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a> · <a href="README.zh.md">中文</a></p>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/path-change-en-dark.svg">
    <img alt="Parts 1 to 3 reach the client through the direct entry. It goes silent, and parts 4 to 6 arrive through the relay from the same exit. The connection from the exit to the site stays open." src="docs/images/path-change-en-light.svg" width="560">
  </picture>
</p>

The **exit** is the server that holds the connection to the site. The client reaches it through **entries**, directly or through a relay. If the direct entry stops answering during a download, the download can continue through the relay from the same byte.

## What to expect

| Mist does | Mist does not promise |
|---|---|
| Keeps a TCP stream open when the path changes **to the same working exit**. Unacknowledged bytes are sent again, and duplicates are dropped. | Saving the stream if the exit is lost or restarted, or if no entry comes back in time (about 12 seconds by default). The application gets an error. |
| Looks for another entry when the current one closes or goes silent. By default it returns to the first entry later. | A switch without a pause. In local tests with a 100 ms round trip, a single transfer resumed about a second after the entry went silent. |
| Carries TCP and connected UDP in one session. The limit is 64 streams, or up to 256 if both sides allow it. | Delivery of every UDP packet. Some may be lost when the path changes. |
| Uses its own channel over TLS 1.3 and HTTP/2. A relay forwards encrypted bytes and does not terminate TLS. | Looking the same as ordinary HTTP/2. Local comparisons show a measurable difference. Real user networks have not been measured. |

Mist is a library, not a VPN. It does not create a network adapter or change routes and DNS.

## Status

**Experiment, v1.0.0-rc.2.** The project passes local checks. Tests on real user networks, a closed pilot and an independent security review are still ahead. The wire format may change.

[Changes in RC2](docs/rc2.md) · [What was checked in RC1 and what remains](docs/rc1.md#что-проверено-и-что-осталось) · [Field test plan](docs/f5-pilot.md)

## Use in Go

```sh
go get github.com/mistgate/mist@v1.0.0-rc.2
```

```go
// Two entries to the same exit: a direct one and a relay.
urls := []string{
	"https://exit.example.com:8443/mist/v1",
	"https://relay.example.com:8443/mist/v1",
}

c, err := mist.NewClient(ctx, urls, credential, httpClient)
if err != nil {
	return err
}
defer c.Close()

conn, err := c.DialContext(ctx, "tcp", "example.com:443")
```

The exit's certificate must be valid for every name in the list, or for the `ServerName` set in your transport. `DialContext` returns a `net.Conn` for TCP or connected UDP. The [local test](mist_test.go) shows the whole cycle, including the exit side.

<details>
<summary>HTTP client, device keys, closing streams and the exit side</summary>

- **Context.** It must live as long as the session.
- **HTTP client.** Use an `*http.Transport` or the Go default. Mist copies its settings into a private pool each time it opens a path and ignores `http.Client.Timeout`. Other `RoundTripper` types return an error matching `errors.ErrUnsupported`. To use a custom transport, pass independent `session.Path.Open` callbacks to `session.Connect`.
- **Device keys.** `mist.NewDeviceClient` signs in with a device key and requires protected resumption on every path. See [authentication modes](pipe/README.md#choosing-the-authentication-mode).
- **Closing.** To send a request up to EOF, call `CloseWrite`, read the response, then call `Close`. TCP `Close` waits up to five seconds until the sent bytes are acknowledged. `Abort` cancels at once. A successful `Close` does not prove that the service processed the request. See [closing streams](docs/f5-close.md).
- **Exit side.** The service owner sets profile checks, address limits and accounting rules. [`HandlerWithAuth`](pipe/README.md#registry-and-policy-failures) compares the signed device ID with the stored one and tells a registry outage from a revoked key. With the older `HandlerWithDevices`, the lookup itself must match IDs **byte for byte**.

</details>

## Build and test

You need Go 1.27; CI uses 1.27.5. The tests run in memory and on loopback. They need no administrator rights, no external server and no route changes.

```sh
go vet ./...
go test ./...
```

<details>
<summary>Separate checks, load tools and the CI set</summary>

The independent format checks need Python 3.11 or later, and the signature check also needs OpenSSL 3. Without them these tests are skipped.

```sh
go test -v -run 'TestH2ActiveDownload|TestV1PythonPeer' .
go run ./cmd/mist-bench
go run ./cmd/mist-soak -idle 500 -active 4 -hold 3m -mib 32
```

[`alpha.yml`](.github/workflows/alpha.yml) runs the following Go checks and then tests the Python alpha:

```sh
go vet ./...
MIST_CUT_MATRIX=0 go test -race -count=1 ./...
go test -timeout 8m -count=1 -run '^TestCutMatrix$' ./session
go test -parallel 2 -fuzz FuzzRead -fuzztime 15s ./frame
```

[`rc.yml`](.github/workflows/rc.yml) tests the library on Windows and Linux, checks compatibility with an earlier v1 build and builds the release archives.

</details>

## Where to go next

The documents are in Russian unless marked otherwise.

- [Specification v1](MIST-V1.md): the format, session behaviour and limits.
- [HTTPS channel](pipe/README.md) (English): authentication and the exit handler.
- [Test results](results/README.md): reports, conditions and raw data.
- [Diagnostic tools](docs/rc-tools.md) (English and Russian): how to run them on one computer.

<details>
<summary>All documents by topic</summary>

| Topic | Documents |
|---|---|
| Releases | [RC2](docs/rc2.md), [RC1: compatibility, upgrade and rollback](docs/rc1.md) |
| Format | [64 streams and settings](docs/f1-settings.md), [window and speed at 100 ms RTT](docs/f1-window.md), [vectors and the Python check](docs/f1-vectors.md), [frame vectors](testdata/v1_frames.json), [frame cost](docs/f5-framing.md) |
| Access | [Device signature and protected RESUME](docs/f1-auth.md), [registering and revoking keys](docs/f1-registration.md) |
| Exit | [Policy and limits](docs/f2-exit.md), [closing streams](docs/f5-close.md), memory [under a 1 GiB limit](docs/f5-memory.md) and [after load](docs/rc-memory.md) |
| Path recovery | [Switching and automatic return](docs/f3-recovery.md), [a 700 ms pause and the 800 ms target](docs/f3-quiet.md), [switch time in the release candidate](docs/rc-recovery.md), [network change and certificate errors](docs/recovery-a2-a3.md), [independent entries](docs/independent-paths-d4-a7.md), [stops after 8, 16 and 32 KiB](docs/f0-freeze.md) |
| Checks | [RC1 summary](docs/rc-validation.md), [phases 0–5 and remaining work](docs/f5-local.md), [Windows engine](docs/rc-network.md), [panel, node and Windows client](results/issue4-interop.md), comparison with plain HTTP/2 [on one system](docs/f4-local.md) and [on two](docs/rc-observation.md), [review #4](docs/issue-4.md) |
| Archive | [Python alpha guide](alpha/ALPHA.md), [lab log](docs/lab-log.md) |

</details>

<details>
<summary>Repository layout</summary>

| Path | Contents |
|---|---|
| [`mist.go`](mist.go) | Go entry point: `mist.NewClient` and `mist.NewDeviceClient` |
| [`session/`](session/) | Session: streams, epochs, replay of unacknowledged bytes, client and server |
| [`frame/`](frame/) | Frame codec v1 |
| [`pipe/`](pipe/) | Channel over TLS 1.3 and HTTP/2, authorization |
| [`cmd/`](cmd/) | `mist-bench` (transfers with and without a path failure), `mist-soak` (long load), `mist-memory` (exit memory, Windows x64) |
| [`testdata/`](testdata/) | Frame vectors and independent Python peers |
| [`tools/`](tools/) | Release build and a summary of field test results |
| [`docs/`](docs/), [`results/`](results/) | Reports, lab log, raw measurements, logo and pictures |
| [`alpha/`](alpha/) | The earlier standalone alpha in Python and the lab rig |

</details>

<details>
<summary>Earlier standalone alpha in Python</summary>

```sh
cd alpha
python -m unittest discover -s tests
python build_alpha.py --output dist
```

The archive appears in `alpha/dist/mist-alpha.zip`. The alpha supports one switch and a fixed TCP target. It runs over two Hysteria 2 tunnels, so it needs a Hysteria binary. Mist v1 has its own transport and does not depend on Hysteria.

The alpha and Go v1 formats are incompatible. Do not move keys or profiles between them. See the [guide](alpha/ALPHA.md).

</details>

## Mistgate

Mist is developed alongside [Mistgate](https://github.com/Mistgate/mistgate), a panel for nodes, users and profiles, and its [Windows client](https://github.com/Mistgate/mistgate-client). The site is [mistgate.app](https://mistgate.app). The library works without them. A [loopback test](results/issue4-interop.md) runs the panel, a node and the Windows client with this library.

## License

[GNU Affero General Public License v3.0](LICENSE).
