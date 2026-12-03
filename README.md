# hust-connect

华中科技大学 aTrust VPN 的 Linux 命令行客户端。接入学校统一身份认证后，应用可通过本机 SOCKS5 或 HTTP 代理访问校内资源。代理根据网关下发的资源和 DNS 策略分流。

## 构建

需要 Go 1.27.4 或更高版本。CI 使用 Go 1.27.4。首版构建和发布目标为 Linux amd64。

```sh
GOWORK=off CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' ./cmd/hust-connect
./hust-connect --help
```

上述命令与 Linux CLI 发布构建均省略调试符号。使用调试器时可去掉 `-ldflags`。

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

aTrust 域名规则提供的静态地址优先。其余 `hust.edu.cn` 域名通过获授权的 VPN 隧道查询校内 DNS（`202.114.0.131`、`202.114.0.242`）。校内 DNS 解析失败时，代理返回连接错误。其他命中 aTrust 域名规则的域名使用网关 DNS，剩余域名使用系统 DNS。目标连接仍按 aTrust 的域名或 IP 资源分流。

```sh
curl --proxy socks5h://127.0.0.1:1080 http://www.hust.edu.cn/
curl --proxy http://127.0.0.1:1081 https://www.hust.edu.cn/
```

## 桌面开发版

Linux 上可用 Fyne 窗口连接和断开。GUI 默认尝试恢复当前用户的已保存会话，首次登录可在设置里选择企业微信扫码或浏览器认证。默认模式为 `Manual proxy`，需要在使用代理的应用里填写 HTTP `127.0.0.1:1081` 或 SOCKS5 `127.0.0.1:1080`。使用默认端口时，请先退出运行中的 CLI。

Debian / Ubuntu 的原生 Wayland 构建需要 Go、GCC、`pkg-config`、`libgl1-mesa-dev`、`libwayland-dev` 和 `libxkbcommon-dev`。

```sh
GOWORK=off CGO_ENABLED=1 go build -trimpath -ldflags='-s -w' -tags wayland,no_emoji -o hust-connect-gui ./cmd/hust-connect-gui
./hust-connect-gui
```

同时支持 X11 和 Wayland 时，需要额外安装 `xorg-dev`，并使用 `-tags no_emoji`。测试可用 `go test -tags ci,no_emoji ./...`，GUI 测试使用内存驱动。

默认构建省略 Fyne 内置的 Emoji 字体，Emoji 显示依赖系统字体。需要内置字体时，移除 `no_emoji` 标签。

Linux Wayland 会话默认使用应用自绘标题栏，可用 `./hust-connect-gui --native-frame` 使用系统窗口框。自绘标题栏支持最小化和关闭，移动窗口使用桌面环境的窗口移动操作。

aTrust 数据隧道默认沿用上游兼容行为，使用 TLS 加密，但跳过节点证书校验。登录网关仍校验证书。GUI 和 CLI 可通过 `--tunnel-server-name` 启用隧道证书校验，并指定 VPN 管理员提供的证书名称。CLI 还可通过 `--ca-file` 加载管理员提供的 CA 并启用校验。

关闭窗口默认断开连接并退出。若桌面显示了托盘菜单，可从中选择 `Keep in tray`，使本次运行期间关窗后连接继续保持。通过 `Quit` 断开并退出。

桌面图标源文件为 `internal/gui/icons/app.svg`。修改后，在仓库根目录运行 `sh scripts/update-icon.sh`，并提交生成的窗口与托盘 PNG 和 Windows 图标资源。生成需要 ImageMagick 7 及 LLVM 的 `llvm-rc`、`llvm-cvtres`。如果 LLVM 工具名带版本后缀，可用 `LLVM_RC` 和 `LLVM_CVTRES` 指定命令。日常构建可直接使用仓库中的资源。

### 自动系统代理

断开时，可在 Settings 把 Network mode 切换为 `System proxy`。连接后，遵循桌面代理设置的浏览器和其他应用会自动使用本地 HTTP 代理。SSH 等直接建立连接的应用仍需单独配置。

- KDE Plasma 6 使用 `kreadconfig6`、`kwriteconfig6` 和 `gdbus`。Chromium 的 KDE 后端读取常规的 `~/.config/kioslaverc` 或 `XDG_CONFIG_DIRS` 中的同名文件。
- GNOME 需要 `gsettings`，以及 `gjs` 或带 PyGObject 的 Python 3，用于区分未设置与显式保存的默认值。
- Windows 和 macOS 后端处于原生验证前阶段。macOS 修改网络服务代理时须通过系统授权，后端需要使用 macOS SDK 和 CGO 构建。配置受策略管理或包含后端无法安全保存的字段时，连接会报告错误。

CLI 可同样选择自动系统代理，或者单独触发崩溃恢复。

```sh
./hust-connect --mode system-proxy
./hust-connect --recover-system-proxy
```

断开会恢复先前设置。异常退出后，GUI 下次启动会尝试恢复。若已检测到其他程序修改了相关设置，恢复会提示冲突并保留当前设置和恢复记录。

### Linux TUN

Linux 桌面端可在 Settings 的 Network mode 选择 **TUN**。需要 `/dev/net/tun`、iproute2、polkit（含桌面授权代理），以及使用 `127.0.0.53` stub 的 systemd-resolved。

```sh
GOWORK=off CGO_ENABLED=0 go build -trimpath -o dist/hust-connect-tun ./cmd/hust-connect-tun
sudo install -D -o root -g root -m 0755 dist/hust-connect-tun /usr/libexec/hust-connect-tun
```

用普通用户启动桌面程序并点击 Connect。登录后，polkit 会为独立的 TUN helper 请求管理员授权。CLI 可在桌面会话里使用 `./hust-connect --mode tun`。

TUN 只安装校内资源的 IPv4 路由，并对校内和网关下发的域名配置分域 DNS。断开时，helper 撤销 TUN 接口的 DNS，内核在最后一个设备描述符关闭后移除接口及其路由。当前会话使用连接时的物理出口，切换 Wi-Fi 或有线网络后需要重新连接。首次验证请选用没有运行 Clash TUN 的桌面会话。

实现依赖 [Linux TUN/TAP 接口](https://docs.kernel.org/networking/tuntap.html) 和 [systemd-resolved 分域 DNS](https://www.freedesktop.org/software/systemd/man/latest/systemd-resolved.service.html)。

## Android

Android 版通过系统 VPN 接入校园 IPv4 资源。点击 **Connect** 后按系统提示授权 VPN，在学校页面登录即可使用。手机上其他应用可以直接访问有权限的校园资源，无需配置本地代理。

Linux 构建需要 Go 1.27.4、JDK 17、SDK Platform 36、Build Tools 36.0.0 和 NDK 28.2.13676358。设置 `JAVA_HOME`、`ANDROID_HOME`、`ANDROID_NDK_HOME`，将 Go 工具和 SDK 的 `platform-tools` 加入 `PATH`。Gradle 8.13 由 Wrapper 提供，Android Gradle Plugin 固定为 8.13.2。

```sh
go install golang.org/x/mobile/cmd/gomobile@v0.0.0-20261202152028-1141fba19917
go install golang.org/x/mobile/cmd/gobind@v0.0.0-20261202152028-1141fba19917
./scripts/build-android.sh
adb -d install -r android/app/build/outputs/apk/debug/app-debug.apk
```

在已授权 USB 调试的 arm64 手机上打开 **HUST Connect**，选择 **Connect**，在显示 `pass.hust.edu.cn` 的学校页面完成登录。看到 **Connected** 后，可在手机浏览器或其他应用中访问校园资源，例如 `http://gcxl.hust.edu.cn/`。

VPN 建立后，网关下发的 IPv4 资源前缀、虚拟域名地址和虚拟 DNS 进入 TUN。Go Core 继续按 aTrust 策略匹配资源，并分别向校园 DNS 或当前网络的 DNS 解析域名。其余 IPv4 流量使用原有网络。此版本连接期间不转发 IPv6，Android 专用 DNS 和浏览器安全 DNS 可能绕过校园 DNS 解析。

前台服务负责保持连接和在 Wi-Fi 与移动网络间切换后重连。允许通知后可从通知栏查看状态和断开。手机强制停止应用或应用进程被终止后，重新打开 App 并选择 **Connect** 可尝试恢复已保存会话。选择 **Disconnect** 会结束连接并保留会话。要清除会话，先断开，然后从 **Settings** 的 **Account** 区选择 **Clear saved session**。**Logs** 可查看和复制近期的连接事件。

开发包的包名为 `io.github.hikaede.hustconnect.debug`，使用本机调试签名并关闭应用和 WebView 的调试。构建目标为 arm64，最低 API 为 26。

正式包包名为 `io.github.hikaede.hustconnect`。运行 `./scripts/build-android.sh release` 可生成 `android/app/build/outputs/apk/release/app-release-unsigned.apk`。使用维护者自己的 Android 签名密钥签名，并用 SDK 的 `apksigner verify` 验证。正式包的后续升级应继续使用同一包名与签名。分发 APK 时同时提供对应源码和 SHA-256。

## 来源与许可

本项目衍生自 zju-connect 的 `8576e7a16076c4175d6dbe276573a353cf7260be`。感谢 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect) 的贡献者。

本项目按 [GNU Affero General Public License v3.0](LICENSE) 发布。分发二进制时在同一发布点提供对应源码与构建脚本。若通过网络向用户提供与修改版交互的服务，按许可证第 13 节向这些用户显著提供免费获取运行版本对应源码的方式。
