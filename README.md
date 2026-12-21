<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-thread-dark.svg">
    <img alt="Mist" src="docs/brand/lockup-thread-light.svg" height="64">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Mistgate/mist/actions/workflows/alpha.yml"><img alt="Validate" src="https://github.com/Mistgate/mist/actions/workflows/alpha.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <img alt="Release candidate" src="https://img.shields.io/badge/status-RC1-orange">
</p>

<p align="center"><b>English</b> · <a href="README.ru.md">Русский</a> · <a href="README.zh.md">中文</a></p>

**v1.0.0-rc.1** · [Release notes and local test results](docs/rc1.md) · [Diagnostic tools](docs/rc-tools.md). Field validation is pending.

Mist keeps open TCP streams alive when the network path changes **to the same working exit**. For example, if the direct entry stops answering, a download can continue through a relay from the same byte. If the exit itself is lost, the application gets an error. UDP may lose packets.

Mist is a session layer written in Go, not a VPN. The v1 transport is its own channel over TLS 1.3 and HTTP/2.

> **Status: experiment.** The project passes local checks. A public pilot, an independent security review and measurements on real user networks are still ahead. The frame format may change.

## Where to start

The specification and the review documents are written in Russian.

| What you need | Where to start |
|---|---|
| Understand the promises and limits | [Specification v1](MIST-V1.md) (Russian) |
| Read the review findings | [Status #4, measurements and open questions](docs/issue-4.md) (Russian) |
| Build the library and check the format | [Go API](mist.go), [TLS 1.3 and HTTP/2 channel](pipe/README.md), [frame vectors](testdata/v1_frames.json) |
| Connect the panel, a node and the Windows client | [End-to-end test across three repositories](results/issue4-interop.md) (Russian) |
| Review test results and outstanding pilot work | [Phase 0–5 status](docs/f5-local.md) (Russian) |
| Configure path recovery and automatic return | [Recovery policy, benchmarks and tradeoffs](docs/f3-recovery.md) (Russian) |
| Compare a 700 ms pause, silent failure and socket closure | [Single TCP transfer and the 800 ms recovery target](docs/f3-quiet.md) (Russian) |
| Try the earlier standalone alpha | [Guide for a single TCP service](alpha/ALPHA.md) (Russian) |
| Find older measurements | [Lab log](docs/lab-log.md) (Russian) |

## Repository layout

| Path | Contents |
|---|---|
| [`mist.go`](mist.go) | Go entry point: `mist.NewClient` |
| [`session/`](session/) | Session: streams, epochs, replay of unacknowledged bytes, client and server |
| [`frame/`](frame/) | Frame codec v1 |
| [`pipe/`](pipe/) | Channel over TLS 1.3 and HTTP/2, authorization |
| [`cmd/`](cmd/) | `mist-bench` (throughput) and `mist-soak` (long-running load) |
| [`testdata/`](testdata/) | Frame vectors and an independent Python peer |
| [`docs/`](docs/), [`results/`](results/) | Review notes, lab log and raw measurement results |
| [`alpha/`](alpha/) | The earlier standalone alpha in Python and the lab rig |
| [`docs/brand/`](docs/brand/) | Logo files |

## Build and test

You need Go 1.27 (CI uses 1.27.5) and Python 3.11+ for the independent frame check. The tests run on loopback and in memory. They need no administrator rights, no external server and no route changes.

```sh
go vet ./...
go test ./...
go test -v -run 'TestH2ActiveDownload|TestV1PythonPeer' .
go run ./cmd/mist-bench
go run ./cmd/mist-soak -idle 500 -active 4 -hold 3m -mib 32
```

CI ([`alpha.yml`](.github/workflows/alpha.yml)) runs the full set:

```sh
go vet ./...
MIST_CUT_MATRIX=0 go test -race -count=1 ./...
go test -timeout 8m -count=1 -run '^TestCutMatrix$' ./session
go test -parallel 2 -fuzz FuzzRead -fuzztime 15s ./frame
```

## Using the library

The application calls `mist.NewClient` with HTTPS addresses, a credential and an HTTP/2 client. The context lives as long as the session.

Use an `*http.Transport` or the Go default. Mist clones the settings into a private pool on every path opening. Other `RoundTripper` types return an error matching `errors.ErrUnsupported`. To use a custom transport, provide independent `session.Path.Open` callbacks to `session.Connect`.

On the exit, match the signed device ID **byte for byte** against the stored ID. A legacy `HandlerWithDevices` lookup must enforce this itself. Use [`HandlerWithAuth`](pipe/README.md#registry-and-policy-failures) to check the stored ID in Mist and distinguish a registry outage from a revocation.

```go
c, err := mist.NewClient(ctx, []string{"https://exit.example.com:8443/mist/v1", "https://relay.example.com:8443/mist/v1"}, credential, httpClient)
if err != nil {
	return err
}
defer c.Close()
conn, err := c.DialContext(ctx, "tcp", "example.com:443")
```

`DialContext` opens TCP and connected UDP streams. To send a request up to EOF, call `CloseWrite`, then read the response and call `Close`. TCP `Close` waits up to five seconds for outstanding data acknowledgments. Use `Abort` for immediate cancellation. See [shutdown semantics](docs/f5-close.md) (Russian). On the exit side, the service owner sets profile checks, address limits and accounting rules. The [local test](mist_test.go) shows the whole cycle.

## Standalone alpha in Python

```sh
cd alpha
python -m unittest discover -s tests
python build_alpha.py --output dist
```

The archive appears in `alpha/dist/mist-alpha.zip`. The alpha ran over two Hysteria 2 tunnels as paths A and B, so it needs a Hysteria binary. Mist v1 does not depend on Hysteria: it has its own transport over TLS 1.3 and HTTP/2. The alpha supports one switch and a fixed TCP target. The alpha and Go v1 formats are incompatible. Do not move keys or profiles between them.

## Mistgate

Mist is developed alongside Mistgate.

| Project | What it is |
|---|---|
| [Mistgate/mistgate](https://github.com/Mistgate/mistgate) | The panel: nodes, users and profiles |
| [Mistgate/mistgate-client](https://github.com/Mistgate/mistgate-client) | The Windows client |
| [mistgate.app](https://mistgate.app) | Site and documentation |

The [interop test](results/issue4-interop.md) runs the panel, a node and the Windows client against this library on loopback. Mist does not require Mistgate: the Go library stands on its own.

## License

[GNU Affero General Public License v3.0](LICENSE).
