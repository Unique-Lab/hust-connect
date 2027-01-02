// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/egoist/mygo"
	native "github.com/egoist/mygo/ui"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
	"github.com/Unique-Lab/hust-connect/internal/log"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/state"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

const (
	appTitle        = "HUST Connect"
	manualMode      = "手动代理"
	systemProxyMode = "系统代理"
	tunMode         = "TUN"
	maxLogLines     = 500
)

type sessionController interface {
	Start(context.Context, controller.Options) error
	Stop(context.Context) error
	State() controller.Snapshot
	Changed() <-chan struct{}
}

type face struct {
	status, detail, mode, action, issue string
	lamp                                uint32
	travel                              float32
	interactive, disabled               bool
}

type sessionWindow struct {
	show, hide, exit, minimize func()
	applyTheme                 func()
	prefs                      preferences
	face                       *native.Signal[face]
	dark                       *native.Signal[bool]
	page                       *native.Signal[string]
	qr                         *native.Signal[*native.Bitmap]
	logText                    *native.Signal[string]
	trayItem                   *mygo.MenuItem
	tray                       *mygo.Tray
	saveError                  *native.Signal[string]
	browserLogin               bool
	notify                     func(string)
	background                 func() bool
	trayHintShown              bool
	chooseBrowser              func() ([]string, error)
	qrPending                  *native.Signal[string]
	issue                      string
	logs                       []string
	last                       controller.Status
	lastHealth                 controller.Health
	controller                 sessionController
	ctx                        context.Context
	dispatch                   func(func())
	recovering                 bool
	stopping                   bool
	quitting                   bool
	fromSettings               bool
	qrExpired                  *native.Signal[bool]
	tunnelServerName           string
}

// Run owns the desktop session, including cleanup after an OS quit.
func Run(session sessionController, tunnelServerName string) error {
	mygo.App.SetName(appTitle)
	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}

	prefs, prefsErr := loadPreferences()
	if err := registerFonts(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var recovered <-chan struct{}
	mygo.App.WhenReady(func() {
		// QR dismissal can run during Stop. Post it without waiting on the
		// UI thread, which may itself be waiting for session cleanup.
		var win *mygo.Window
		w := newSessionWindow(ctx, session, func(fn func()) { win.Update(fn) })
		w.prefs = prefs
		w.tunnelServerName = tunnelServerName
		if prefsErr != nil {
			w.showIssue("无法加载设置，已使用默认值，请检查网络模式和登录设置")
		}
		if tunnelServerName == "" {
			w.logAt(log.Warn, "Tunnel TLS verification disabled")
		} else {
			w.log("Tunnel TLS verification required")
		}
		win = w.open()
		mygo.App.OnSecondInstance(func(_ []string, _ string) {
			if win.IsMinimized() {
				win.Restore()
			}
			win.Show()
			win.Focus()
		})
		recovered = w.recoverSystemProxy(systemproxy.RecoverOnStartup)
		go w.watch()
	})
	err := mygo.App.Run()
	cancel()
	cleanup := stopOnExit(session)
	if recovered != nil {
		<-recovered
	}
	return errors.Join(err, cleanup)
}

// Stop retains cleanup errors after the session ends. Keep platform details private.
func stopOnExit(session sessionController) error {
	err := session.Stop(context.Background())
	if err == nil || controller.IsOnlyCanceled(err) {
		return nil
	}
	if session.State().Mode == controller.ModeTUN {
		return errors.New("TUN cleanup failed. Check network routes and DNS settings.")
	}
	return errors.New("System proxy cleanup failed. Check desktop proxy settings or run hust-connect --recover-system-proxy.")
}

func newSessionWindow(ctx context.Context, session sessionController, dispatch func(func())) *sessionWindow {
	w := &sessionWindow{
		controller: session, ctx: ctx,
		face:      native.NewSignal(face{}),
		page:      native.NewSignal(""),
		saveError: native.NewSignal(""),
		dark:      native.NewSignal(false),
		qrExpired: native.NewSignal(false),
		qrPending: native.NewSignal(""),
		qr:        native.NewSignal[*native.Bitmap](nil),
		logText:   native.NewSignal(""),
	}
	w.dispatch = func(update func()) {
		dispatch(func() {
			if ctx.Err() == nil {
				update()
			}
		})
	}
	w.log("Desktop ready, build " + buildRevision())
	w.log("Platform " + runtime.GOOS)
	w.render()
	return w
}

func (w *sessionWindow) open() *mygo.Window {
	w.applyTheme = func() {
		mygo.Theme.SetSource(mygo.ThemeSource(w.prefs.Appearance))
		w.dark.Set(mygo.Theme.IsDark())
	}
	w.applyTheme()
	mygo.Theme.OnUpdated(func() { w.dark.Set(mygo.Theme.IsDark()) })
	win := mygo.NewWindow(mygo.WindowOptions{
		Title: appTitle, Width: homeWidth, Height: windowHeight,
		Hidden: true, Frameless: true, Transparent: true, CornerRadius: frameRadius,
		DisableResize: true, DisableMaximize: true, DisableFullScreen: true,
		Content: native.View(w.view),
	})
	win.OnReadyToShow(win.Show)
	w.chooseBrowser = func() ([]string, error) {
		return mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: win, Title: "选择浏览器程序", ButtonLabel: "选择", TreatPackagesAsDirectories: true})
	}
	w.background = func() bool { return !win.IsVisible() || win.IsMinimized() }
	w.notify = func(body string) {
		if !mygo.NotificationsSupported() {
			return
		}
		n := mygo.NewNotification(mygo.NotificationOptions{Title: appTitle, Body: body, Silent: true})
		n.OnClick(w.show)
		if err := n.Show(); err != nil {
			w.logAt(log.Warn, "无法发送桌面通知")
		}
	}
	w.minimize = win.Minimize
	w.show = func() {
		if win.IsMinimized() {
			win.Restore()
		}
		win.Show()
		win.Focus()
	}
	w.hide, w.exit = win.Hide, mygo.App.Quit
	win.OnClose(func(e *mygo.CloseEvent) {
		if !w.quitting || w.stopping {
			e.PreventDefault()
			w.closeWindow()
		}
	})
	mygo.App.OnBeforeQuit(w.beforeQuit)
	icon := resource("icons/app.png")
	_ = win.SetIcon(icon)
	f := w.face.Peek()
	tray, err := mygo.NewTray(mygo.TrayOptions{Icon: trayIcon(f.lamp), ToolTip: f.trayTip()})
	if err != nil {
		w.logAt(log.Warn, "System tray unavailable")
		return win
	}
	w.tray = tray
	tray.SetMenu(w.trayMenu())
	tray.OnClick(w.show)
	mygo.App.OnWillQuit(func(*mygo.QuitEvent) { tray.Destroy() })
	return win
}

func (w *sessionWindow) beforeQuit(e *mygo.QuitEvent) {
	if e.SessionEnding {
		// Logout cannot be vetoed. Stop also waits for an in-flight disconnect.
		w.quitting = true
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := w.controller.Stop(ctx); err != nil {
			w.logAt(log.Warn, "Session cleanup did not complete successfully")
		}
		return
	}
	if !w.quitting || w.stopping {
		e.PreventDefault()
		w.quit()
	}
}

func (w *sessionWindow) trayMenu() *mygo.Menu {
	item := func(label string, fn func()) *mygo.MenuItem {
		return &mygo.MenuItem{Label: label, Click: func(*mygo.MenuItem, *mygo.Window) { fn() }}
	}
	w.trayItem = item(w.face.Peek().action, w.toggle)
	return mygo.NewMenu([]*mygo.MenuItem{item("显示主窗口", w.show), w.trayItem, mygo.Separator(), item("退出", w.quit)})
}

func buildRevision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				return setting.Value
			}
		}
	}
	return "dev"
}

func (ui *sessionWindow) watch() {
	for {
		changed := ui.controller.Changed()
		ui.dispatch(ui.render)
		var tick <-chan time.Time
		if state := ui.controller.State(); state.Status == controller.Connected && state.EffectiveMode != controller.ModeManual && state.Mode != controller.ModeManual {
			tick = time.After(time.Second)
		}
		select {
		case <-tick:
		case <-ui.ctx.Done():
			return
		case <-changed:
		}
	}
}

func (ui *sessionWindow) recoverSystemProxy(recoverProxy func(context.Context) error) <-chan struct{} {
	ui.recovering = true
	ui.render()
	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(ui.ctx, 5*time.Second)
		err := recoverProxy(ctx)
		cancel()
		close(done)
		if ui.ctx.Err() != nil {
			return
		}
		ui.dispatch(func() {
			ui.recovering = false
			ui.render()
			if err == nil {
				ui.log("Proxy recovery check completed")
			} else {
				message := systemProxyIssue(err)
				if message == "" {
					message = "无法恢复系统代理，请检查系统代理设置"
				}
				ui.showIssue(message)
			}
		})
	}()
	return done
}

func (ui *sessionWindow) toggle() {
	if ui.recovering || ui.stopping || ui.quitting {
		return
	}
	switch ui.controller.State().Status {
	case controller.Disconnected:
		ui.startWith(ui.prefs.Login)
	case controller.Connecting, controller.Connected:
		ui.stop()
	}
}

func (ui *sessionWindow) startWith(method string) {
	ui.browserLogin = method == "browser"
	ui.qrExpired.Set(false)
	ui.closeSettings()
	stateFile, err := state.DefaultPath()
	if err != nil {
		ui.showIssue("找不到本机登录信息目录")
		return
	}
	handler, err := hustauth.NewDesktopHandler(method, 0, ui.prefs.Browser, ui.showQR)
	if err != nil {
		ui.showIssue(connectionIssue(err))
		return
	}
	ui.showIssue("")
	err = ui.controller.Start(ui.ctx, controller.Options{
		Gateway: controller.DefaultGateway, SOCKSAddr: controller.DefaultSOCKSAddr, HTTPAddr: controller.DefaultHTTPAddr,
		StateFile: stateFile, LoginMethod: caslogin.LoginMethod(""), ChallengeHandler: handler,
		Mode: ui.preferredNetworkMode(), RequireSystemProxy: true, TunnelServerName: ui.tunnelServerName,
	})
	if err != nil {
		ui.showIssue(connectionIssue(err))
		return
	}
	ui.render()
}

func (ui *sessionWindow) stop() { ui.stopThen(nil) }

func (ui *sessionWindow) stopThen(after func()) {
	if ui.stopping {
		return
	}
	ui.stopping = true
	ui.render()
	go func() {
		err := ui.controller.Stop(context.Background())
		ui.dispatch(func() {
			ui.stopping = false
			if err == nil && ui.quitting {
				ui.exit()
				return
			}
			ui.quitting = false
			ui.render()
			if err != nil {
				ui.showIssue(connectionIssue(err))
				ui.show()
			} else if after != nil && ui.editable() {
				after()
			}
		})
	}()
}

func (ui *sessionWindow) quit() {
	if ui.quitting {
		return
	}
	ui.quitting = true
	// A completed cleanup failure is retained by Stop. Allow an explicit
	// quit after it was reported, instead of retrying an ended session forever.
	if ui.controller.State().Status == controller.Disconnected && !ui.stopping {
		ui.exit()
		return
	}
	ui.stop()
}

func (ui *sessionWindow) closeWindow() {
	if ui.trayItem != nil && !ui.quitting {
		ui.hide()
		if !ui.trayHintShown && ui.notify != nil {
			ui.trayHintShown = true
			ui.notify("HUST Connect 已在后台运行，可从托盘打开或退出")
		}
		return
	}
	ui.quit()
}

func (ui *sessionWindow) render() {
	state := ui.controller.State()
	mode := ui.networkMode(state)
	if ui.stopping {
		state.Status = controller.Disconnecting
	} else if pending := ui.qrPending.Peek(); pending != "" {
		// A cached session can skip sign-in and go straight to resources.
		waiting := false
		switch state.Diagnostics.Stage {
		case "", "prepare", "listen", "gateway":
			waiting = true
		case "sign-in":
			waiting = pending == "qr"
		}
		if state.Status != controller.Connecting || !waiting {
			ui.qrPending.Set("")
		}
	}
	action, logStatus := "连接", "Disconnected"
	switch state.Status {
	case controller.Connecting:
		action, logStatus = "取消连接", "Connecting"
	case controller.Connected:
		action, logStatus = "断开连接", "Connected"
	case controller.Disconnecting:
		action, logStatus = "断开中…", "Disconnecting"
	}
	disabled := ui.recovering || state.Status == controller.Disconnecting
	if ui.trayItem != nil {
		prev := ui.face.Peek()
		if prev.action != action {
			ui.trayItem.SetLabel(action)
		}
		if prev.disabled != disabled {
			ui.trayItem.SetEnabled(!disabled)
		}
	}
	if ui.last != state.Status {
		if state.Status == controller.Disconnected && !ui.quitting && ui.notify != nil && ui.background() {
			switch ui.last {
			case controller.Connected:
				ui.notify("连接已意外断开，点击查看详情")
			case controller.Connecting:
				if state.Err != nil {
					ui.notify("连接失败，点击查看详情")
				}
			}
		}
		// Read-only settings reflect a snapshot. Dismiss it on transition
		// so a mode change or disconnect cannot leave obsolete ports on screen.
		if ui.page.Peek() != "连接记录" {
			ui.closeSettings()
		}
		ui.log(logStatus + " (" + string(mode) + ")")
	}
	switch {
	case state.Status == controller.Connected:
		warning := healthMessage(state.Health)
		if state.Health.Refreshes > ui.lastHealth.Refreshes {
			ui.log("Session refreshed")
		}
		if warning == "" && ui.lastHealth.Warning() != "" {
			ui.log("Network checks recovered")
		}
		ui.setIssue(strings.TrimSpace(systemProxyIssue(state.ProxyIssue) + "\n" + warning))
	case state.Status == controller.Disconnected && state.Err != nil:
		var probe *atrust.NodeProbeError
		if ui.last != state.Status && errors.As(state.Err, &probe) {
			ui.logAt(log.Warn, probe.Error())
		}
		ui.setIssue(connectionIssue(state.Err))
	case ui.last == controller.Connected:
		ui.setIssue("")
	}
	ui.updateFace(state, face{mode: networkModeLabel(mode), action: action, disabled: disabled})
	ui.last = state.Status
	ui.lastHealth = state.Health
}

func healthMessage(h controller.Health) string {
	var lines []string
	if h.GatewayCheckFailed {
		lines = append(lines, "网关身份验证失败，请断开并联系管理员")
	}
	if h.ProxyChanged {
		lines = append(lines, "系统代理已更改或不可用，请检查后重新连接")
	}
	if h.UnavailableGroups > 0 {
		lines = append(lines, fmt.Sprintf("正在重新连接 %d 个资源组", h.UnavailableGroups))
	}
	if h.DNSFailed {
		lines = append(lines, "VPN 域名解析失败")
	}
	if h.RefreshFailed {
		lines = append(lines, "登录信息刷新失败，正在重试")
	}
	if h.DomainFull {
		lines = append(lines, "TUN 地址已用完，可改用手动代理")
	}
	if h.DomainWriteFailed {
		lines = append(lines, "无法保存 TUN 地址，请检查磁盘空间")
	}
	return strings.Join(lines, "\n")
}

func connectionIssue(err error) string {
	if message := systemProxyIssue(err); message != "" {
		return message
	}
	var closeErr *core.TUNCloseError
	if errors.As(err, &closeErr) {
		if runtime.GOOS == "windows" {
			return "未能确认 TUN 清理完成，请退出其他华科 VPN 实例后重新连接 TUN 以恢复 DNS"
		}
		return "TUN 清理未完成，请检查网络路由和 DNS 设置"
	}
	var listen *net.OpError
	var dns *net.DNSError
	info := controller.ClassifyConnectionError(err)
	var probe *atrust.NodeProbeError
	var path *os.PathError
	switch {
	case errors.Is(err, platform.ErrTUNAuthorizationCanceled):
		return "已取消 TUN 授权，请重新连接并允许访问"
	case errors.Is(err, platform.ErrTUNActive):
		return "已有 HUST Connect 正在使用或关闭 TUN，请等待断开后重试"
	case errors.Is(err, platform.ErrTUNDNSConflict):
		return "校园域名与现有 DNS 规则冲突，请关闭其他 VPN 的 TUN 模式或改用手动代理"
	case errors.Is(err, platform.ErrTUNRouteConflict):
		if runtime.GOOS == "windows" {
			return "校园网地址与现有路由重叠，请关闭其他软件的 TUN 模式或改用手动代理"
		}
		return "TUN 路由冲突，请断开其他 VPN 或使用手动代理"
	case errors.Is(err, platform.ErrTUNHelperMissing), errors.Is(err, platform.ErrTUNHelperProtocol):
		return "请安装与当前版本配套的 TUN 辅助程序后重新连接"
	case errors.Is(err, platform.ErrTUNDNS):
		if runtime.GOOS == "windows" {
			return "TUN 无法使用 DNS，请检查网络的 DNS 设置或改用手动代理"
		}
		return "TUN 无法解析域名，请检查 systemd-resolved 后重新连接"
	case errors.Is(err, platform.ErrTUNUplink):
		return "网络已切换或不可用，请检查网络后重新连接"
	case errors.Is(err, platform.ErrTUNPolicy):
		return "当前路由策略不支持 TUN，请选择手动代理"
	case errors.Is(err, atrust.ErrInvalidClientData):
		return "登录信息已失效，请在设置中清除登录信息后重新连接"
	case errors.As(err, &path) && errors.Is(err, os.ErrPermission):
		return "权限不足，请检查登录信息目录和浏览器程序的访问权限"
	case errors.Is(err, platform.ErrDesktopTUN):
		return "无法启用 TUN，请检查授权、路由和 DNS 设置"
	case errors.Is(err, hustauth.ErrBrowserUnsupported):
		return "不支持此浏览器，请选择 Edge、Chrome 或 Chromium，或改用二维码"
	case errors.Is(err, hustauth.ErrBrowserUnavailable):
		return "未找到浏览器，请在登录设置中选择浏览器程序或改用二维码"
	case errors.Is(err, hustauth.ErrBrowserStart):
		return "无法启动浏览器，请在登录设置中改用二维码"
	case errors.As(err, &probe):
		return "未找到可用的隧道节点，请检查网络后重试"
	case errors.As(err, &listen) && listen.Op == "listen":
		return "无法使用本地代理端口，请关闭其他代理软件后重试"
	case errors.As(err, &path):
		return "无法访问本地文件，请检查浏览器路径和登录信息目录"
	case info.Certificate:
		return "无法验证 VPN 服务器证书，请检查网络和系统时间"
	}
	timedOut := info.Timeout
	if info.Stage != "" {
		switch info.Stage {
		case atrust.SetupGateway:
			return "无法读取网关配置，请检查网络后重试"
		case atrust.SetupSignIn:
			if timedOut {
				return "登录超时，请重试或在登录设置中切换登录方式"
			}
			return "校园网登录失败，请重试或在登录设置中切换登录方式"
		case atrust.SetupResources:
			return "登录成功，但无法加载校内资源配置，请稍后重试"
		case atrust.SetupTunnel:
			return "节点可用，但建立隧道或分配地址失败，请重新连接"
		}
	}
	if errors.As(err, &dns) {
		return "无法解析服务器地址，请检查 DNS 设置后重试"
	}
	if timedOut {
		return "连接超时，请检查网络后重试"
	}
	return "连接中断，请检查网络和登录状态后重试"
}

func systemProxyIssue(err error) string {
	switch {
	case errors.Is(err, systemproxy.ErrRecoveryBlocked):
		return "登录前无法安全恢复原系统代理，请检查系统代理设置"
	case errors.Is(err, controller.ErrSystemProxyRestore):
		return "无法恢复原系统代理，请检查系统代理设置"
	case errors.Is(err, controller.ErrSystemProxyApply), errors.Is(err, controller.ErrSystemProxyPrepare):
		return "请检查系统代理设置\n可在网络模式中选择手动代理"
	case errors.Is(err, systemproxy.ErrActive):
		return "其他 HUST Connect 会话正在使用系统代理，请先断开"
	case errors.Is(err, systemproxy.ErrConflict):
		return "系统代理已被其他程序更改，请检查系统代理设置后重试"
	case errors.Is(err, systemproxy.ErrUnavailable):
		return "无法访问系统代理，请检查系统代理设置或改用手动代理"
	default:
		return ""
	}
}

func (ui *sessionWindow) showIssue(message string) {
	ui.setIssue(message)
	ui.updateFace(ui.controller.State(), ui.face.Peek())
}

func (ui *sessionWindow) setIssue(message string) {
	if ui.issue == message {
		return
	}
	ui.issue = message
	if message != "" {
		ui.logAt(log.Warn, message)
	}
}

func (ui *sessionWindow) updateFace(state controller.Snapshot, f face) {
	status, detail := "未连接", ""
	lamp := uint32(0xaaa99e)
	travel := float32(0)
	interactive := false
	if ui.stopping {
		state.Status = controller.Disconnecting
	}
	switch state.Status {
	case controller.Connecting:
		status = "连接中"
		detail = map[string]string{"gateway": "正在联系网关", "sign-in": "正在登录", "resources": "正在加载资源", "probe": "正在选择节点", "tunnel": "正在建立隧道", "system-proxy": "正在设置系统代理"}[state.Diagnostics.Stage]
		if ui.browserLogin && state.Diagnostics.Stage == "sign-in" {
			detail = "请在浏览器中完成登录"
		}
		if detail == "" {
			detail = "正在准备连接"
		}
		travel, lamp = 43, 0xffb83a
	case controller.Disconnecting:
		status, travel, lamp = "断开中", 43, 0xffb83a
	case controller.Connected:
		status, travel, lamp = "已连接", 86, 0x95e161
		elapsed := int(state.Diagnostics.Online().Seconds())
		detail = fmt.Sprintf("%02d:%02d:%02d", elapsed/3600, elapsed/60%60, elapsed%60)
		if ui.networkMode(state) == controller.ModeManual {
			detail, interactive = "查看代理端口", true
		}
		if ui.issue != "" {
			lamp = 0xffb83a
			detail, interactive = "查看连接警告", true
		}
	default:
		if ui.recovering {
			status = "检查代理中"
		} else if ui.issue != "" {
			status, detail, interactive, lamp = "连接失败", "查看错误详情", true, 0xe44038
			if state.Err == nil {
				status = "未连接"
			}
			switch state.Diagnostics.FailedAt {
			case "gateway":
				detail = "无法连接网关"
			case "sign-in":
				detail = "登录失败"
			case "resources":
				detail = "加载资源失败"
			case "probe", "tunnel":
				detail = "建立隧道失败"
			case "cleanup":
				detail = "清理未完成"
			}
			switch {
			case errors.Is(state.Err, hustauth.ErrBrowserUnsupported):
				detail = "不支持此浏览器"
			case errors.Is(state.Err, hustauth.ErrBrowserUnavailable):
				detail = "未找到可用浏览器"
			case errors.Is(state.Err, hustauth.ErrBrowserStart):
				detail = "无法启动浏览器"
			case errors.Is(state.Err, controller.ErrSystemProxyRestore):
				status, detail = "未连接", "清理未完成"
			case errors.Is(state.Err, controller.ErrSystemProxyApply), errors.Is(state.Err, controller.ErrSystemProxyPrepare):
				status, detail = "未连接", "系统代理设置失败"
			case errors.Is(state.Err, context.DeadlineExceeded):
				detail = "连接超时"
			}
		}
	}
	f.issue = ui.issue
	f.status, f.detail, f.interactive, f.lamp, f.travel = status, detail, interactive, lamp, travel
	if ui.tray != nil {
		prev := ui.face.Peek()
		if prev.lamp != f.lamp {
			if err := ui.tray.SetIcon(trayIcon(f.lamp), false); err != nil {
				ui.logAt(log.Warn, "Could not update tray icon")
			}
		}
		if prev.trayTip() != f.trayTip() {
			ui.tray.SetToolTip(f.trayTip())
		}
	}
	ui.face.Set(f)
}

func (ui *sessionWindow) log(event string) { ui.logAt(log.Info, event) }

func (ui *sessionWindow) logAt(level log.Level, event string) {
	if len(ui.logs) == maxLogLines {
		copy(ui.logs, ui.logs[1:])
		ui.logs = ui.logs[:maxLogLines-1]
	}
	ui.logs = append(ui.logs, log.Line(level, "gui", event))
	if ui.page.Peek() == "连接记录" {
		ui.logText.Set(strings.Join(ui.logs, "\n"))
	}
}
