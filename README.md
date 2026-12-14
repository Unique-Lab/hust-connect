# hust-connect

华中科技大学 aTrust VPN 的非官方客户端，提供桌面 CLI、GUI 和 Android 系统 VPN。若遇到联网或登录问题，可以暂时停用本客户端，回到[学校指引中的官方 aTrust 客户端](https://ncc.hust.edu.cn/wlyjsfw/fwlb/xbVPN.htm)。

## 下载

| 平台 | 架构 | 产物 |
| --- | --- | --- |
| Linux | amd64、arm64 | CLI、GUI、TUN helper（`.tar.gz`） |
| Windows | amd64、arm64 | CLI、GUI（`.zip`） |
| macOS | Apple Silicon（arm64） | CLI、`HUST Connect.app`（`.tar.gz`，未经 Apple 公证） |
| Android | arm64-v8a | 调试 APK、未签名 release APK（Android 8.0+） |

日常构建从 [Actions](https://github.com/Unique-Lab/hust-connect/actions) 下载。推送 `vMAJOR.MINOR.PATCH` 标签会在构建通过后将各平台产物、对应源码和 `SHA256SUMS` 发布到 [Releases](https://github.com/Unique-Lab/hust-connect/releases)。

## 桌面使用

GUI 点击橙色开关连接，再次点击可取消或断开。左下角查看日志，右下角设置登录方式和外观。点击状态下方的提示可查看错误详情或复制手动代理地址。

CLI 运行 `hust-connect`（Windows 使用 `hust-connect.exe`），用 `--help` 查看参数。默认网关为 `vpn1.hust.edu.cn:443`。浏览器登录使用 Chrome 或 Chromium。Linux GUI 优先使用 Wayland，可用 `FYNE_PLATFORM=x11 ./hust-connect-gui` 指定 X11。桌面版统一使用系统边框和标题栏。

使用 `--login=qr` 时，用企业微信扫描终端中的二维码。窗口过小、无法获取尺寸或标准错误被重定向时，CLI 会给出临时 PNG 路径，并在扫码等待结束后删除文件。如果方块字符显示异常或扫码困难，可设置 `TERM=dumb` 强制使用 PNG。

- **手动代理**（默认）使用 HTTP `127.0.0.1:1081` 或 SOCKS5 `127.0.0.1:1080`。CLI 监听非回环地址需加 `--allow-lan`。两种代理均无身份验证，请只向可信设备开放。
- **系统代理** 在断开后点击「网络模式」切换，CLI 使用 `--mode system-proxy`。断开时恢复原设置，异常退出后可运行 `hust-connect --recover-system-proxy`。Linux 支持 KDE Plasma 6 和 GNOME，macOS 修改设置时需要系统授权。
- **TUN** 目前仅支持 Linux IPv4。需要 `/dev/net/tun`、iproute2、polkit（含桌面授权代理）和已启用 `127.0.0.53` stub 的 systemd-resolved。安装发布包中的 helper 后，在「网络模式」选择 **TUN**，或运行 `hust-connect --mode tun`。

```sh
sudo install -D -o root -g root -m 0755 hust-connect-tun /usr/libexec/hust-connect-tun
```

升级 Linux 版时请同时替换安装在 `/usr/libexec` 的 TUN helper。可用 `hust-connect --check-tun` 检查本地依赖。

断开连接会保留登录会话。

aTrust 数据隧道默认跳过节点证书校验。用 `--tunnel-server-name` 启用校验，CLI 用 `--ca-file` 加载管理员提供的 CA 也会启用节点校验。登录网关始终校验证书。

## Android 使用

安装调试 APK，打开 **HUST Connect**，点 **Connect** 并授权系统 VPN。在学校页面登录后，通过手机浏览器或其他应用访问校园资源，例如 `http://gcxl.hust.edu.cn/`。Android 专用 DNS 和浏览器安全 DNS 可能绕过校内解析。

**Disconnect** 会保留登录会话。需要清除时，先断开，再进入 **Settings → Account → Clear saved session**。**Logs** 可查看和复制近期连接事件。反馈前请检查日志，不要发送账号、会话文件、登录二维码、完整认证 URL 或校园资源清单。普通问题请注明版本、平台和接入方式；涉及账号或安全的细节请私下联系维护者，不要贴到公开 issue。

## 从源码构建

需要 Go 1.27.4 或更高版本。Linux GUI 需要 GCC、`pkg-config`、`libgl1-mesa-dev`、`libwayland-dev`、`libxkbcommon-dev` 和 `xorg-dev`。

```sh
GOWORK=off go build ./cmd/hust-connect  # macOS 系统代理需要启用 cgo
# 仅 Linux TUN 需要
GOWORK=off CGO_ENABLED=0 go build ./cmd/hust-connect-tun
GOWORK=off CGO_ENABLED=1 go build -tags no_emoji ./cmd/hust-connect-gui
GOWORK=off go test -race -tags ci,no_emoji ./...
```

Android 需要 JDK 17、SDK Platform 36、Build Tools 36.0.0 和 NDK 28.2.13676358。设置 `JAVA_HOME`、`ANDROID_HOME` 和 `ANDROID_NDK_HOME`，将 Go 工具目录及 SDK 的 `platform-tools` 加入 `PATH`。

```sh
version=$(cd mobile && GOWORK=off go list -m -f '{{.Version}}' golang.org/x/mobile)
go install "golang.org/x/mobile/cmd/gomobile@$version"
go install "golang.org/x/mobile/cmd/gobind@$version"
./scripts/build-android.sh all
adb -d install -r android/app/build/outputs/apk/debug/app-debug.apk
```

正式 APK 位于 `android/app/build/outputs/apk/release/app-release-unsigned.apk`，安装前须签名。同一包名的后续升级须使用相同签名。

## 离线端到端测试

Linux amd64 可用 `./scripts/test-e2e.sh /absolute/path/to/hust-connect` 验证已解包的 CLI。

## 来源与许可

本项目衍生自 [zju-connect](https://github.com/Mythologyli/zju-connect) 的 `8576e7a16076c4175d6dbe276573a353cf7260be`。感谢 zju-connect 和 [EasierConnect](https://github.com/lyc8503/EasierConnect) 的贡献者。

本项目使用 [AGPL-3.0](LICENSE)。分发二进制时提供对应源码及构建脚本。
