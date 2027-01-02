# hust-connect

华中科技大学 aTrust VPN 的轻量级非官方客户端，方便同学在校外访问校内网站和服务。

## 下载

在 [Actions](https://github.com/Unique-Lab/hust-connect/actions) 页面，打开一次构建成功的记录，在 **Artifacts** 中下载对应平台的压缩包，解压后再按下表操作。

| 设备 | 文件名末尾 | 下载后打开 |
| --- | --- | --- |
| Windows（Intel 或 AMD） | `windows-amd64.zip` | 解压后双击 `hust-connect-gui.exe` |
| Windows（ARM） | `windows-arm64.zip` | 解压后双击 `hust-connect-gui.exe` |
| Mac（Apple 芯片） | `darwin-arm64.tar.gz` | 解压后打开 `HUST Connect.app` |
| Linux（Intel 或 AMD） | `linux-amd64.tar.gz` | 解压后运行 `./hust-connect-gui` |
| Linux（64 位 ARM） | `linux-arm64.tar.gz` | 解压后运行 `./hust-connect-gui` |
| Android 8.0 及以上（64 位 ARM） | `android-arm64-debug.apk` | 安装后打开 **HUST Connect** |

macOS 版未经 Apple 公证。Linux 图形界面需要 GTK 4.14 或更高版本。Android 请选表中的调试版，带 `unsigned` 的安装包尚未签名，无法直接安装。

## 快速开始

### 电脑

1. 桌面版默认使用「系统代理」。如需只为指定应用配置代理，可在 **网络模式** 选择「手动代理」。
2. 点击橙色开关，默认使用企业微信二维码登录。也可以在连接前点右下角的 **设置 → 登录设置 → 浏览器**，保存后再连接。浏览器登录需要 Edge、Chrome 或 Chromium。
3. 显示「已连接」后，用遵循系统代理设置的浏览器打开校内网站。用完后再次点击开关即可断开。

### Android

1. 点击连接开关，按系统提示允许建立 VPN 连接。
2. 点击 **打开企业微信**，在扫一扫中从相册选择二维码。Android 10 及以上会临时保存二维码，Android 8 和 9 需先截图。也可以用其他设备扫码，或选择 **网页登录**。
3. 再次点击开关即可断开。如需清除登录信息，断开后进入 **设置 → 清除登录信息**。

电脑和手机断开连接后都会保留登录状态。

## 常见问题与反馈

**已连接，为什么打不开校内网站？**

- 电脑上先看「网络模式」。如果显示「手动代理」，可断开后切换到「系统代理」再连接，或点击「查看代理端口」，把地址填入需要联网的应用。若显示「系统代理设置失败」，点击提示查看详情。
- Android 的「私人 DNS」（部分系统称「专用 DNS」）和浏览器的「安全 DNS」可能绕过校内域名解析。若只有校内域名打不开，请检查这两项设置。

**登录或联网失败怎么办？**

电脑上点击状态下方的「查看错误详情」。急需访问校内资源时，可先断开本客户端，按 [学校指引](https://imo.hust.edu.cn/wlyjsfw/fwlb/xywVPN1.htm) 使用官方 aTrust 客户端。

**如何反馈问题？**

电脑上点击窗口左下角的「连接记录」，Android 上点击「连接记录」。提交 [Issue](https://github.com/Unique-Lab/hust-connect/issues) 时请注明版本、操作系统、网络模式和复现步骤。分享前请检查日志和截图，删去账号、登录二维码、完整认证链接及校园资源清单。不要上传会话文件。涉及账号或安全的问题请私下联系维护者。

## 高级使用

### 桌面网络模式

断开后可切换模式。桌面压缩包内也提供命令行程序 `hust-connect`（Windows 为 `hust-connect.exe`）。

| 模式 | 适用场景 | 命令行参数 |
| --- | --- | --- |
| 手动代理 | 只为指定应用配置代理 | `--mode manual` |
| 系统代理（桌面版默认） | 让遵循系统代理设置的应用使用 VPN | `--mode system-proxy` |
| TUN（Linux、Windows IPv4） | 让不支持代理的应用也能访问校内资源。Windows 请完整解压，保留同目录的 `wintun.dll` 和 `hust-connect-tun.exe`，连接时同意管理员授权。 | `--mode tun` |

- **手动代理**提供 HTTP `127.0.0.1:1081` 和 SOCKS5 `127.0.0.1:1080`。命令行监听非回环地址需加 `--allow-lan`。两种代理均无身份验证，请只向可信设备开放。
- **系统代理**在断开时恢复原设置。若异常退出后代理未恢复，运行 `hust-connect --recover-system-proxy`。Linux 支持 KDE Plasma 6 和 GNOME，macOS 修改设置时需要系统授权。
- **协议支持范围**：当前版本仅支持 **TCP 隧道和校内 DNS（UDP/53）**，不支持通用 L3 隧道及非 DNS UDP。标记为 L3-only（`enableTCPPrefL3` 且无普通 TCP 规则覆盖）或纯 UDP 的校内资源会返回不支持错误，不会静默降级为直连。

<details>
<summary>Linux TUN 安装与升级</summary>

需要 `/dev/net/tun`、iproute2、polkit（含桌面授权代理）和启用 `127.0.0.53` stub 的 systemd-resolved。在解压目录中安装辅助程序并检查依赖：

```sh
sudo install -D -o root -g root -m 0755 hust-connect-tun /usr/libexec/hust-connect-tun
./hust-connect --check-tun
```

检查通过后，在「网络模式」选择 TUN，或运行 `./hust-connect --mode tun`。每次升级客户端时，请用新包中的辅助程序重新执行安装命令。

</details>

### 命令行与登录

默认网关为 `vpn1.hust.edu.cn:443`。以下示例在 Linux 或 macOS 的解压目录中运行：

```sh
./hust-connect --help                         # 查看全部参数
./hust-connect --login=qr --mode system-proxy # 企业微信扫码登录并启用系统代理
```

扫码时若终端无法显示二维码，按提示打开临时 PNG。若显示异常，可用 `TERM=dumb ./hust-connect --login=qr` 强制生成 PNG。扫码等待结束后会自动删除该文件。

Linux 图形界面如需指定 X11，可运行 `GDK_BACKEND=x11 ./hust-connect-gui`。Debian / Ubuntu 的 GTK 运行库包名为 `libgtk-4-1`。

### 证书校验

登录网关始终校验证书。**aTrust 数据隧道默认跳过节点证书校验**。命令行可用 `--tunnel-server-name` 指定证书名称并启用校验，或用 `--ca-file` 加载管理员提供的 CA 并启用校验。

## 从源码构建与测试

需要 Go 1.27.4 或更高版本。在仓库根目录运行以下命令。发布版附带对应源码和 `SHA256SUMS`。

<details>
<summary>桌面端构建与离线测试</summary>

Linux 和 Windows 桌面版可禁用 cgo，macOS 系统代理和 Go 竞态检测需要启用 cgo。

```sh
GOWORK=off go build ./cmd/hust-connect
GOWORK=off go build ./cmd/hust-connect-gui
GOWORK=off CGO_ENABLED=0 go build ./cmd/hust-connect-tun  # Linux 和 Windows TUN 需要
GOWORK=off go test -race ./...
```

在 Linux amd64 上，可对解压后的命令行程序运行离线端到端测试：

```sh
./scripts/test-e2e.sh /absolute/path/to/hust-connect
```

</details>

<details>
<summary>Android 构建与安装</summary>

Android 需要 JDK 17、SDK Platform 36、Build Tools 36.0.0 和 NDK 28.2.13676358。设置 `JAVA_HOME`、`ANDROID_HOME` 和 `ANDROID_NDK_HOME`，将 Go 工具目录及 SDK 的 `platform-tools` 加入 `PATH`。

```sh
version=$(cd mobile && GOWORK=off go list -m -f '{{.Version}}' golang.org/x/mobile)
go install "golang.org/x/mobile/cmd/gomobile@$version"
go install "golang.org/x/mobile/cmd/gobind@$version"
./scripts/build-android.sh all
adb -d install -r android/app/build/outputs/apk/debug/app-debug.apk
```

未签名的发布版 APK 位于 `android/app/build/outputs/apk/release/app-release-unsigned.apk`，安装前须签名。同一包名的后续升级须使用相同签名。

</details>

## 来源与许可

本项目衍生自 [zju-connect](https://github.com/Mythologyli/zju-connect) 的 `8576e7a16076c4175d6dbe276573a353cf7260be`。感谢 zju-connect 和 [EasierConnect](https://github.com/lyc8503/EasierConnect) 的贡献者。

本项目使用 [AGPL-3.0](LICENSE)。分发二进制时提供对应源码及构建脚本。
