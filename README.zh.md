<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-thread-dark.svg">
    <img alt="Mist" src="docs/brand/lockup-thread-light.svg" height="64">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Mistgate/mist/actions/workflows/alpha.yml"><img alt="Validate" src="https://github.com/Mistgate/mist/actions/workflows/alpha.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="许可证：AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <img alt="候选版本" src="https://img.shields.io/badge/status-RC2-orange">
</p>

<p align="center"><a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <b>中文</b></p>

**v1.0.0-rc.2** · [变更与本地测试结果](docs/rc2.md) · [诊断工具](docs/rc-tools.md)。仍需在真实网络中验证。

当网络路径切换到**同一个仍在工作的出口**时，Mist 可以让已打开的 TCP 流保持不断。例如，直连入口不再响应时，下载可以经由中继从同一个字节继续。如果出口本身丢失，应用会收到错误。UDP 允许丢包。

Mist 是用 Go 编写的会话层，不是 VPN。v1 的传输是它自己的通道，运行在 TLS 1.3 和 HTTP/2 之上。

> **状态：实验。** 项目已通过本地检查。公开试点、独立安全审查以及在用户网络中的测量尚未完成。帧格式可能会改变。

## 从哪里开始

规范和评审文档均为俄文。

| 需求 | 入口 |
|---|---|
| 查看测试结果和待办事项 | [阶段 0–5](docs/f5-local.md)（俄文） |
| 了解承诺与边界 | [v1 规范](MIST-V1.md)（俄文） |
| 查看评审意见 | [状态 #4、测量与未决问题](docs/issue-4.md)（俄文） |
| 构建库并检查格式 | [Go API](mist.go)、[TLS 1.3 与 HTTP/2 通道](pipe/README.md)、[帧测试向量](testdata/v1_frames.json) |
| 连接面板、节点和 Windows 客户端 | [三个仓库的端到端测试](results/issue4-interop.md)（俄文） |
| 试用之前的独立 alpha | [单个 TCP 服务的说明](alpha/ALPHA.md)（俄文） |
| 查找旧的测量数据 | [实验日志](docs/lab-log.md)（俄文） |

## 仓库结构

| 目录 | 内容 |
|---|---|
| [`mist.go`](mist.go) | Go 入口：`mist.NewClient` |
| [`session/`](session/) | 会话：流、纪元、未确认字节的重传、客户端与服务端 |
| [`frame/`](frame/) | v1 帧编解码 |
| [`pipe/`](pipe/) | 基于 TLS 1.3 和 HTTP/2 的通道，以及授权 |
| [`cmd/`](cmd/) | `mist-bench`（吞吐量）和 `mist-soak`（长时间负载） |
| [`testdata/`](testdata/) | 帧测试向量和独立的 Python 对端 |
| [`docs/`](docs/)、[`results/`](results/) | 评审记录、实验日志和原始测量结果 |
| [`alpha/`](alpha/) | 之前基于 Python 的独立 alpha 和实验台 |
| [`docs/brand/`](docs/brand/) | 标志文件 |

## 构建与测试

需要 Go 1.27（CI 使用 1.27.5）；独立的帧检查还需要 Python 3.11 及以上。测试在回环地址和内存中运行，不需要管理员权限、外部服务器，也不会修改路由。

```sh
go vet ./...
go test ./...
go test -v -run 'TestH2ActiveDownload|TestV1PythonPeer' .
go run ./cmd/mist-bench
go run ./cmd/mist-soak -idle 500 -active 4 -hold 3m -mib 32
```

CI（[`alpha.yml`](.github/workflows/alpha.yml)）运行完整的一组命令：

```sh
go vet ./...
MIST_CUT_MATRIX=0 go test -race -count=1 ./...
go test -timeout 8m -count=1 -run '^TestCutMatrix$' ./session
go test -parallel 2 -fuzz FuzzRead -fuzztime 15s ./frame
```

## 使用库

应用调用 `mist.NewClient`，传入 HTTPS 地址、凭据和 HTTP/2 客户端。上下文在会话结束前一直有效。

请使用 `*http.Transport` 或 Go 默认的传输层。每次打开路径时，Mist 都会复制配置并建立独立的连接池。对于其他类型的 `RoundTripper`，函数会返回可用 `errors.Is` 匹配的 `errors.ErrUnsupported` 错误。如需自定义传输层，请向 `session.Connect` 提供各自独立的 `session.Path.Open` 回调。

出口端必须将签名中的设备 ID 与存储的 ID **逐字节比对**。使用旧版 `HandlerWithDevices` 时，查询函数必须自行检查。使用 [`HandlerWithAuth`](pipe/README.md#registry-and-policy-failures) 时，Mist 会核对记录中的 ID，并区分存储服务故障与密钥撤销。

```go
c, err := mist.NewClient(ctx, []string{"https://exit.example.com:8443/mist/v1", "https://relay.example.com:8443/mist/v1"}, credential, httpClient)
if err != nil {
	return err
}
defer c.Close()
conn, err := c.DialContext(ctx, "tcp", "example.com:443")
```

通过 `DialContext` 可以打开 TCP 流和已连接的 UDP 流。如需把请求发送到 EOF，先调用 `CloseWrite`，再读取响应并调用 `Close`。TCP 的 `Close` 最多等待五秒以确认剩余数据。如需立即取消，请使用 `Abort`。详见[关闭语义](docs/f5-close.md)（俄文）。在出口一侧，服务所有者负责配置档案校验、地址限制和计量规则。完整流程见[本地测试](mist_test.go)。

## 基于 Python 的独立 alpha

```sh
cd alpha
python -m unittest discover -s tests
python build_alpha.py --output dist
```

压缩包会生成在 `alpha/dist/mist-alpha.zip`。该 alpha 运行在两条 Hysteria 2 隧道之上，分别作为路径 A 和 B，因此需要 Hysteria 可执行文件。Mist v1 不依赖 Hysteria：它在 TLS 1.3 和 HTTP/2 之上有自己的传输。alpha 只支持一次切换和固定的 TCP 目标。alpha 与 Go v1 的格式互不兼容，请不要在两者之间迁移密钥或档案。

## Mistgate

Mist 与 Mistgate 一起开发。

| 项目 | 说明 |
|---|---|
| [Mistgate/mistgate](https://github.com/Mistgate/mistgate) | 面板：节点、用户和档案 |
| [Mistgate/mistgate-client](https://github.com/Mistgate/mistgate-client) | Windows 客户端 |
| [mistgate.app](https://mistgate.app) | 网站与文档 |

[端到端测试](results/issue4-interop.md)在回环地址上让面板、节点和 Windows 客户端与本库一起运行。Mist 不依赖 Mistgate：这个 Go 库可以单独使用。

## 许可证

[GNU Affero General Public License v3.0](LICENSE)。
