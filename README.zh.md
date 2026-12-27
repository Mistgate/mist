<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/lockup-dark.svg">
    <img alt="Mist" src="docs/brand/lockup-light.svg" height="72">
  </picture>
</p>

<p align="center">用 Go 编写的实验性会话层。通往同一出口的网络路径改变时，它让已打开的 TCP 流保持不断。</p>

<p align="center">
  <a href="https://github.com/Mistgate/mist/actions/workflows/alpha.yml"><img alt="构建检查" src="https://github.com/Mistgate/mist/actions/workflows/alpha.yml/badge.svg"></a>
  <a href="#状态"><img alt="状态：RC2，实验" src="https://img.shields.io/badge/%E7%8A%B6%E6%80%81-RC2%EF%BC%8C%E5%AE%9E%E9%AA%8C-orange"></a>
  <img alt="Go 1.27" src="https://img.shields.io/badge/go-1.27-00ADD8">
  <a href="LICENSE"><img alt="许可证：AGPL-3.0" src="https://img.shields.io/badge/%E8%AE%B8%E5%8F%AF%E8%AF%81-AGPL--3.0-blue"></a>
</p>

<p align="center"><a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <b>中文</b></p>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/path-change-zh-dark.svg">
    <img alt="第 1 至 3 块经直连入口到达客户端。直连入口不再响应后，第 4 至 6 块经中继从同一个出口到达。出口与网站的连接保持打开。" src="docs/images/path-change-zh-light.svg" width="560">
  </picture>
</p>

**出口**是与网站保持连接的服务器。客户端通过**入口**到达出口，可以直连，也可以经过中继。如果下载过程中直连入口不再响应，下载可以经由中继从同一个字节继续。

## 能做什么，不承诺什么

| Mist 能做到 | Mist 不承诺 |
|---|---|
| 路径切换到**同一个仍在工作的出口**时，保持 TCP 流不断。未确认的字节会重新发送，重复的字节会被丢弃。 | 在出口丢失或重启时，或者所有入口都没有及时恢复时（默认约 12 秒），保住这条流。此时应用会收到错误。 |
| 当前入口关闭或不再响应时，寻找另一个入口。默认情况下，之后会回到第一个入口。 | 没有停顿的切换。在往返时延为 100 毫秒的本地测试中，单个传输在入口停止响应约一秒后恢复。 |
| 在一个会话中承载 TCP 流和已连接的 UDP 流。上限为 64 条，双方都允许时最多 256 条。 | 每个 UDP 数据包都能送达。切换路径时可能会丢失一部分。 |
| 使用自己的通道，运行在 TLS 1.3 和 HTTP/2 之上。中继只转发加密字节，不终止 TLS。 | 与普通 HTTP/2 完全一样。本地对比显示存在可测量的差异，尚未在用户网络中测量。 |

Mist 是一个库，不是 VPN。它不会创建网络适配器，也不会修改路由和 DNS。

## 状态

**实验阶段，v1.0.0-rc.2。** 项目已通过本地检查。用户网络中的实地测试、封闭试点和独立安全审查尚未完成。帧格式可能会改变。

[RC2 的变更](docs/rc2.md) · [RC1 已检查的内容与剩余工作](docs/rc1.md#что-проверено-и-что-осталось) · [实地测试计划](docs/f5-pilot.md)

## Go 示例

```sh
go get github.com/mistgate/mist@v1.0.0-rc.2
```

```go
// 通往同一个出口的两个入口：直连和中继。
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

出口的证书必须对列表中的每个名称有效，或者对您在传输层中设置的 `ServerName` 有效。`DialContext` 为 TCP 或已连接的 UDP 返回 `net.Conn`。包括出口一侧在内的完整流程见[本地测试](mist_test.go)。

<details>
<summary>HTTP 客户端、设备密钥、关闭流以及出口一侧</summary>

- **上下文。** 它必须在会话结束前一直有效。
- **HTTP 客户端。** 请使用 `*http.Transport` 或 Go 默认的传输层。每次打开路径时，Mist 都会把配置复制到独立的连接池，并忽略 `http.Client.Timeout`。其他类型的 `RoundTripper` 会返回可用 `errors.Is` 匹配 `errors.ErrUnsupported` 的错误。如需自定义传输层，请向 `session.Connect` 提供各自独立的 `session.Path.Open` 回调。
- **设备密钥。** `mist.NewDeviceClient` 使用设备密钥签名登录，并要求每条路径都支持受保护的恢复。参见[认证模式](pipe/README.md#choosing-the-authentication-mode)（英文）。
- **关闭。** 如需把请求发送到 EOF，先调用 `CloseWrite`，读取响应后再调用 `Close`。TCP 的 `Close` 最多等待五秒，直到已发送的字节得到确认。`Abort` 会立即取消。`Close` 成功并不证明服务已处理请求。参见[关闭流](docs/f5-close.md)。
- **出口一侧。** 服务所有者负责配置档案校验、地址限制和计量规则。[`HandlerWithAuth`](pipe/README.md#registry-and-policy-failures) 会把签名中的设备 ID 与存储的 ID 进行比对，并区分存储服务故障与密钥撤销。使用旧版 `HandlerWithDevices` 时，查询函数必须自行**逐字节比对** ID。

</details>

## 构建与测试

需要 Go 1.27，CI 使用 1.27.5。测试在内存和回环地址上运行，不需要管理员权限和外部服务器，也不会修改路由。

```sh
go vet ./...
go test ./...
```

<details>
<summary>单独的检查、负载工具和 CI 命令</summary>

独立的格式检查需要 Python 3.11 及以上，签名检查还需要 OpenSSL 3。如果没有安装，这些测试会被跳过。

```sh
go test -v -run 'TestH2ActiveDownload|TestV1PythonPeer' .
go run ./cmd/mist-bench
go run ./cmd/mist-soak -idle 500 -active 4 -hold 3m -mib 32
```

[`alpha.yml`](.github/workflows/alpha.yml) 先运行以下 Go 检查，然后测试 Python alpha：

```sh
go vet ./...
MIST_CUT_MATRIX=0 go test -race -count=1 ./...
go test -timeout 8m -count=1 -run '^TestCutMatrix$' ./session
go test -parallel 2 -fuzz FuzzRead -fuzztime 15s ./frame
```

[`rc.yml`](.github/workflows/rc.yml) 在 Windows 和 Linux 上测试本库，检查与较早 v1 版本的兼容性，并构建发布压缩包。

</details>

## 接下来看什么

除非另有说明，文档均为俄文。

- [v1 规范](MIST-V1.md)：格式、会话行为和限制。
- [HTTPS 通道](pipe/README.md)（英文）：认证和出口处理程序。
- [测试结果](results/README.md)：报告、测试条件和原始数据。
- [诊断工具](docs/rc-tools.md)（英文和俄文）：如何在一台计算机上运行。

<details>
<summary>按主题列出的全部文档</summary>

| 主题 | 文档 |
|---|---|
| 版本 | [RC2](docs/rc2.md)、[RC1：兼容性、升级与回滚](docs/rc1.md) |
| 格式 | [64 条流与参数](docs/f1-settings.md)、[窗口与 100 毫秒往返时延下的速度](docs/f1-window.md)、[测试向量与 Python 检查](docs/f1-vectors.md)、[帧测试向量](testdata/v1_frames.json)、[每帧开销](docs/f5-framing.md) |
| 访问 | [设备签名与受保护的 RESUME](docs/f1-auth.md)、[密钥注册与撤销](docs/f1-registration.md) |
| 出口 | [策略与限制](docs/f2-exit.md)、[关闭流](docs/f5-close.md)、内存：[1 GiB 限制下](docs/f5-memory.md)和[负载之后](docs/rc-memory.md) |
| 路径恢复 | [切换与自动返回](docs/f3-recovery.md)、[700 毫秒停顿与 800 毫秒目标](docs/f3-quiet.md)、[候选版本的切换时间](docs/rc-recovery.md)、[网络变化与证书错误](docs/recovery-a2-a3.md)、[相互独立的入口](docs/independent-paths-d4-a7.md)、[在 8、16 和 32 KiB 后停止](docs/f0-freeze.md) |
| 检查 | [RC1 汇总](docs/rc-validation.md)、[阶段 0–5 与剩余工作](docs/f5-local.md)、[Windows 引擎](docs/rc-network.md)、[面板、节点和 Windows 客户端](results/issue4-interop.md)、与普通 HTTP/2 的对比：[一个系统](docs/f4-local.md)和[两个系统](docs/rc-observation.md)、[评审 #4](docs/issue-4.md) |
| 存档 | [Python alpha 说明](alpha/ALPHA.md)、[实验日志](docs/lab-log.md) |

</details>

<details>
<summary>仓库结构</summary>

| 路径 | 内容 |
|---|---|
| [`mist.go`](mist.go) | Go 入口：`mist.NewClient` 和 `mist.NewDeviceClient` |
| [`session/`](session/) | 会话：流、纪元、未确认字节的重传、客户端与服务端 |
| [`frame/`](frame/) | v1 帧编解码 |
| [`pipe/`](pipe/) | 基于 TLS 1.3 和 HTTP/2 的通道，以及授权 |
| [`cmd/`](cmd/) | `mist-bench`（有无路径故障时的传输）、`mist-soak`（长时间负载）、`mist-memory`（出口内存，仅 Windows x64） |
| [`testdata/`](testdata/) | 帧测试向量和独立的 Python 对端 |
| [`tools/`](tools/) | 发布构建和实地测试结果汇总 |
| [`docs/`](docs/)、[`results/`](results/) | 报告、实验日志、原始测量数据、标志和图片 |
| [`alpha/`](alpha/) | 之前基于 Python 的独立 alpha 和实验台 |

</details>

<details>
<summary>之前基于 Python 的独立 alpha</summary>

```sh
cd alpha
python -m unittest discover -s tests
python build_alpha.py --output dist
```

压缩包会生成在 `alpha/dist/mist-alpha.zip`。该 alpha 只支持一次切换和固定的 TCP 目标。它运行在两条 Hysteria 2 隧道之上，因此需要 Hysteria 可执行文件。Mist v1 有自己的传输，不依赖 Hysteria。

alpha 与 Go v1 的格式互不兼容，请不要在两者之间迁移密钥或档案。详见[说明](alpha/ALPHA.md)。

</details>

## Mistgate

Mist 与 [Mistgate](https://github.com/Mistgate/mistgate) 一起开发。Mistgate 是管理节点、用户和档案的面板，并有自己的 [Windows 客户端](https://github.com/Mistgate/mistgate-client)。网站是 [mistgate.app](https://mistgate.app)。本库也可以单独使用。[回环地址测试](results/issue4-interop.md)让面板、节点和 Windows 客户端与本库一起运行。

## 许可证

[GNU Affero General Public License v3.0](LICENSE)。
