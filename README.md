# hust-connect

华中科技大学 aTrust VPN 的 Linux 命令行客户端。接入学校统一身份认证后，应用可通过本机 SOCKS5 或 HTTP 代理访问校内资源。代理根据网关下发的资源和 DNS 策略分流。

## 构建

需要 Go 1.25.6 或更高版本。CI 使用 Go 1.25.6。首版构建和发布目标为 Linux amd64。

```sh
GOWORK=off go build ./cmd/hust-connect
./hust-connect --help
```

## 连接

```sh
./hust-connect
```

默认网关为 `vpn1.hust.edu.cn:443`，认证类型为 `auth/httpsOauth2`。默认认证域为 `customOAuth39725`。若它从网关列表中消失，程序只会采用唯一明确的华科统一身份认证候选。若有歧义，使用程序给出的域列表和 `--auth-domain` 指定域。通过 `--gateway host:port` 可以覆盖网关。

- 桌面模式使用 Chrome 或 Chromium 完成登录。通过 `--login=browser` 明确选择桌面模式。
- 无头模式通过终端提示显示的临时二维码图片完成扫码。通过 `--login=qr` 明确选择扫码模式。
- 自动模式根据 `DISPLAY` 和 `WAYLAND_DISPLAY` 选择登录方式。通过 `--login-timeout` 配置等待时间。

会话保存于 `${XDG_STATE_HOME:-$HOME/.local/state}/hust-connect/client-data.json`。文件以 `0600` 权限原子更新。迁移时可先复制旧会话 JSON，再显式指定副本。若旧会话已失效，客户端会重新认证。

```sh
./hust-connect --state-file /path/to/copied-client-data.json
```

SOCKS5 默认监听 `127.0.0.1:1080`，HTTP 和 CONNECT 默认监听 `127.0.0.1:1081`。这两个代理无需本地认证。通过 `--socks-bind` 和 `--http-bind` 覆盖监听地址。SOCKS5 客户端可使用远端域名解析，让 VPN 策略处理校园域名。按 Ctrl+C 退出。

```sh
curl --proxy socks5h://127.0.0.1:1080 http://www.hust.edu.cn/
curl --proxy http://127.0.0.1:1081 https://www.hust.edu.cn/
```

## 测试与发布

```sh
GOWORK=off go test ./...
GOWORK=off go test -race ./...
HUST_CONNECT_TEST_BROWSER=1 GOWORK=off go test -race -run '^TestBrowserOAuth2Handoff$' ./internal/hustauth
```

浏览器测试使用 Chrome 或 Chromium 和本地模拟网关。真实登录和 VPN 路由验收需要华科账户以及可访问的校园资源。

在干净的版本标签检出中运行 `./scripts/release.sh v0.1.0`。脚本在 `dist/` 生成 Linux amd64 二进制压缩包、同一提交的完整源码压缩包和 SHA-256 校验文件。执行 `go version -m ./hust-connect` 可查看二进制的源码提交。在源码压缩包中可用 Go 1.25.6 运行 `GOWORK=off GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags '-X main.version=v0.1.0' ./cmd/hust-connect` 重新构建。GitHub Actions 在版本标签通过 Linux 检查后将二进制和对应源码发布到同一个 Release。

## 来源与许可

本项目衍生自 zju-connect 的 `8576e7a16076c4175d6dbe276573a353cf7260be`。感谢 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect) 的贡献者。

本项目按 [GNU Affero General Public License v3.0](LICENSE) 发布。分发二进制时在同一发布点提供对应源码与构建脚本。若通过网络向用户提供与修改版交互的服务，按许可证第 13 节向这些用户显著提供免费获取运行版本对应源码的方式。
