# hust-connect

华中科技大学 aTrust VPN 的 Linux 命令行客户端。接入学校统一身份认证后，应用可通过本机 SOCKS5 或 HTTP 代理访问校内资源。代理根据网关下发的资源和 DNS 策略分流。

## 构建

需要 Go 1.27.4 或更高版本。CI 使用 Go 1.27.4。首版构建和发布目标为 Linux amd64。

```sh
GOWORK=off go build ./cmd/hust-connect
./hust-connect --help
```

## 连接

```sh
./hust-connect
```

默认网关为 `vpn1.hust.edu.cn:443`，认证类型为 `auth/httpsOauth2`。默认认证域为 `customOAuth39725`。

- 桌面模式使用 Chrome 或 Chromium 完成登录。通过 `--login=browser` 明确选择桌面模式。
- 无头模式通过终端提示显示的临时二维码图片完成扫码。通过 `--login=qr` 明确选择扫码模式。
- 自动模式根据 `DISPLAY` 和 `WAYLAND_DISPLAY` 选择登录方式。通过 `--login-timeout` 配置等待时间。

会话保存于 `${XDG_STATE_HOME:-$HOME/.local/state}/hust-connect/client-data.json`。

```sh
./hust-connect --state-file /path/to/copied-client-data.json
```

SOCKS5 默认监听 `127.0.0.1:1080`，HTTP 和 CONNECT 默认监听 `127.0.0.1:1081`。

命中 VPN 规则的域名通过规则自带的静态地址或网关 DNS 解析。解析失败时，代理会返回连接错误。其余域名由本机 DNS 解析，解析出的地址仍按 VPN 的 IP 规则分流。

```sh
curl --proxy socks5h://127.0.0.1:1080 http://www.hust.edu.cn/
curl --proxy http://127.0.0.1:1081 https://www.hust.edu.cn/
```

## 来源与许可

本项目衍生自 zju-connect 的 `8576e7a16076c4175d6dbe276573a353cf7260be`。感谢 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect) 的贡献者。

本项目按 [GNU Affero General Public License v3.0](LICENSE) 发布。分发二进制时在同一发布点提供对应源码与构建脚本。若通过网络向用户提供与修改版交互的服务，按许可证第 13 节向这些用户显著提供免费获取运行版本对应源码的方式。
