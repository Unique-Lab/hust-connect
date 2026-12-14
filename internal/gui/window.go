// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"crypto/x509"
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

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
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
	closeToTray                bool
	tunnelServerName           string
}

// Run owns the desktop session, including cleanup after an OS quit.
func Run(session sessionController, tunnelServerName string) error {
	prefs, imported, prefsErr := loadPreferences()
	if err := registerFonts(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var recovered <-chan struct{}
	mygo.App.SetName(appTitle)
	mygo.App.WhenReady(func() {
		// QR dismissal can run during Stop. Post it without waiting on the
		// UI thread, which may itself be waiting for session cleanup.
		var win *mygo.Window
		w := newSessionWindow(ctx, session, func(fn func()) { win.Update(fn) })
		w.prefs = prefs
		w.tunnelServerName = tunnelServerName
		if prefsErr != nil {
			w.showIssue("Desktop settings could not be loaded. Using defaults. Check your network mode and login settings.")
		} else if imported {
			w.showIssue("Imported desktop settings. Check the network mode and browser in Settings before connecting.")
		}
		if tunnelServerName == "" {
			w.logAt(log.Warn, "Tunnel TLS verification disabled")
		} else {
			w.log("Tunnel TLS verification required")
		}
		win = w.open()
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
	var closed *controller.ConnectionCloseError
	if errors.As(err, &closed) && !errors.Is(err, controller.ErrSystemProxyRestore) {
		return errors.New("Local connection cleanup failed.")
	}
	if session.State().Mode == controller.ModeTUN {
		return errors.New("TUN cleanup failed. Check network routes and DNS settings.")
	}
	return errors.New("System proxy cleanup failed. Check desktop proxy settings or run hust-connect --recover-system-proxy.")
}

func newSessionWindow(ctx context.Context, session sessionController, dispatch func(func())) *sessionWindow {
	w := &sessionWindow{
		controller: session, ctx: ctx,
		face:    native.NewSignal(face{}),
		page:    native.NewSignal(""),
		dark:    native.NewSignal(false),
		qr:      native.NewSignal[*native.Bitmap](nil),
		logText: native.NewSignal(""),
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
	w.minimize = win.Minimize
	w.show, w.hide, w.exit = win.Show, win.Hide, mygo.App.Quit
	win.OnClose(func(e *mygo.CloseEvent) {
		if !w.quitting || w.stopping {
			e.PreventDefault()
			w.closeWindow()
		}
	})
	mygo.App.OnBeforeQuit(w.beforeQuit)
	icon := resource("icons/app.png")
	_ = win.SetIcon(icon)
	tray, err := mygo.NewTray(mygo.TrayOptions{Icon: icon, ToolTip: appTitle})
	if err != nil {
		w.logAt(log.Warn, "System tray unavailable")
		return win
	}
	tray.SetMenu(w.trayMenu())
	tray.OnClick(win.Show)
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
	return mygo.NewMenu([]*mygo.MenuItem{item("Show", w.show), w.trayItem, item("Keep in tray", w.keepInTray), mygo.Separator(), item("Quit", w.quit)})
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
					message = "Could not restore the system proxy. Check your desktop proxy settings."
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
		ui.start()
	case controller.Connecting, controller.Connected:
		ui.stop()
	}
}

func (ui *sessionWindow) start() {
	ui.page.Set("")
	stateFile, err := state.DefaultPath()
	if err != nil {
		ui.showIssue("Could not find the local session directory.")
		return
	}
	handler, err := hustauth.NewDesktopHandler(ui.prefs.Login, 0, ui.prefs.Browser, ui.showQR)
	if err != nil {
		ui.showIssue(connectionIssue(err))
		return
	}
	ui.showIssue("")
	err = ui.controller.Start(ui.ctx, controller.Options{
		Gateway: controller.DefaultGateway, SOCKSAddr: controller.DefaultSOCKSAddr, HTTPAddr: controller.DefaultHTTPAddr,
		StateFile: stateFile, LoginMethod: caslogin.LoginMethod(""), ChallengeHandler: handler,
		Mode: ui.preferredNetworkMode(), TunnelServerName: ui.tunnelServerName,
	})
	if err != nil {
		ui.showIssue(connectionIssue(err))
		return
	}
	ui.render()
}

func (ui *sessionWindow) stop() {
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

func (ui *sessionWindow) keepInTray() {
	if !ui.quitting {
		// A tray action confirms that the user can reach the menu on this desktop.
		ui.closeToTray = true
		ui.hide()
	}
}

func (ui *sessionWindow) closeWindow() {
	if ui.closeToTray && !ui.quitting {
		ui.hide()
		return
	}
	ui.quit()
}

func (ui *sessionWindow) render() {
	state := ui.controller.State()
	mode := ui.networkMode(state)
	if ui.stopping {
		state.Status = controller.Disconnecting
	}
	action, logStatus := "Connect", "Disconnected"
	switch state.Status {
	case controller.Connecting:
		action, logStatus = "Cancel", "Connecting"
	case controller.Connected:
		action, logStatus = "Disconnect", "Connected"
	case controller.Disconnecting:
		action, logStatus = "Disconnecting…", "Disconnecting"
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
		// Read-only settings reflect a snapshot. Dismiss it on transition
		// so a fallback or disconnect cannot leave obsolete ports on screen.
		if ui.page.Peek() != "连接记录" {
			ui.page.Set("")
		}
		ui.log(logStatus + " (" + string(mode) + ")")
	}
	switch {
	case state.Status == controller.Connected:
		warning := state.Health.Warning()
		if state.Health.Refreshes > ui.lastHealth.Refreshes {
			ui.log("Session refreshed")
		}
		if warning == "" && ui.lastHealth.Warning() != "" {
			ui.log("Network checks recovered")
		}
		ui.setIssue(strings.TrimSpace(controller.ProxyWarning(state.ProxyIssue) + " " + warning))
	case state.Status == controller.Disconnected && state.Err != nil:
		ui.setIssue(connectionIssue(state.Err))
	case ui.last == controller.Connected:
		ui.setIssue("")
	}
	ui.updateFace(state, face{mode: networkModeLabel(mode), action: action, disabled: disabled})
	ui.last = state.Status
	ui.lastHealth = state.Health
}

func connectionIssue(err error) string {
	if message := systemProxyIssue(err); message != "" {
		return message
	}
	var closed *controller.ConnectionCloseError
	if errors.As(err, &closed) {
		return "Local connection cleanup failed."
	}
	var closeErr *core.TUNCloseError
	if errors.As(err, &closeErr) {
		return "TUN cleanup failed. Check network routes and DNS settings."
	}
	var listen *net.OpError
	var dns *net.DNSError
	var setup *atrust.SetupError
	var probe *atrust.NodeProbeError
	var timeout net.Error
	var path *os.PathError
	var untrusted x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var cert x509.CertificateInvalidError
	switch {
	case errors.Is(err, platform.ErrTUNAuthorizationCanceled):
		return "TUN authorization canceled. Reconnect to approve access."
	case errors.Is(err, platform.ErrTUNRouteConflict):
		return "TUN routes conflict. Disconnect the other VPN or use Manual proxy."
	case errors.Is(err, platform.ErrTUNHelperMissing), errors.Is(err, platform.ErrTUNHelperProtocol):
		return "Install the TUN helper from the same release, then reconnect."
	case errors.Is(err, platform.ErrTUNDNS):
		return "TUN DNS unavailable. Check systemd-resolved and reconnect."
	case errors.Is(err, platform.ErrTUNUplink):
		return "Network changed or unavailable. Reconnect to use the current network."
	case errors.Is(err, platform.ErrTUNPolicy):
		return "TUN cannot use this route policy. Choose Manual proxy."
	case errors.Is(err, atrust.ErrInvalidClientData):
		return "Saved session is invalid. Rename client-data.json and reconnect to sign in again."
	case errors.As(err, &path) && errors.Is(err, os.ErrPermission):
		return "Permission denied. Check access to the session directory and browser executable."
	case errors.Is(err, platform.ErrDesktopTUN):
		return "Linux TUN failed. Run hust-connect --check-tun and check authorization, routes and DNS."
	case errors.Is(err, hustauth.ErrBrowserUnavailable):
		return "Browser unavailable. Set its executable path or choose QR code in Settings."
	case errors.Is(err, hustauth.ErrBrowserStart):
		return "Could not start the temporary sign-in browser. Try QR code in Settings."
	case errors.As(err, &probe):
		return probe.Error()
	case errors.As(err, &listen) && listen.Op == "listen":
		return "Could not open the local proxy ports. Close other proxy clients and retry."
	case errors.As(err, &path):
		return "Could not access a local file. Check the browser path and session directory."
	case errors.As(err, &untrusted), errors.As(err, &hostname), errors.As(err, &cert):
		return "Could not verify the VPN server certificate. Check your network and system clock."
	}
	timedOut := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout())
	if errors.As(err, &setup) {
		switch setup.Stage {
		case atrust.SetupGateway:
			return "Could not read the VPN gateway configuration. Check your network and retry."
		case atrust.SetupSignIn:
			if timedOut {
				return "Campus sign-in timed out. Try again or switch sign-in methods in Settings."
			}
			return "Campus sign-in failed. Try again or switch sign-in methods in Settings."
		case atrust.SetupResources:
			return "Signed in, but could not load your campus resource settings."
		case atrust.SetupTunnel:
			return "A VPN node passed the probe, but tunnel setup or address assignment failed."
		}
	}
	if errors.As(err, &dns) {
		return "Could not resolve a server address. Check your DNS and retry."
	}
	if timedOut {
		return "The connection timed out. Check your network and retry."
	}
	return "Connection ended with an error. Check your network and sign-in, then retry."
}

func systemProxyIssue(err error) string {
	switch {
	case errors.Is(err, systemproxy.ErrRecoveryBlocked):
		return "Could not safely recover the previous system proxy before sign-in. Check your desktop proxy settings."
	case errors.Is(err, controller.ErrSystemProxyRestore):
		return "Could not restore the previous system proxy. Check your desktop proxy settings."
	case errors.Is(err, controller.ErrSystemProxyApply), errors.Is(err, controller.ErrSystemProxyPrepare):
		return controller.ProxyWarning(err)
	case errors.Is(err, systemproxy.ErrActive):
		return "Another HUST Connect session is using the system proxy. Disconnect it and retry."
	case errors.Is(err, systemproxy.ErrConflict):
		return "System proxy settings changed outside HUST Connect. Check your desktop proxy settings and retry."
	case errors.Is(err, systemproxy.ErrUnavailable):
		return "Could not access the system proxy. Check your desktop proxy settings or choose Manual proxy in Settings."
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
		if detail == "" {
			detail = "正在准备连接"
		}
		travel, lamp = 42, 0xffb83a
	case controller.Disconnecting:
		status, travel, lamp = "断开中", 42, 0xffb83a
	case controller.Connected:
		status, travel, lamp = "已连接", 84, 0x95e161
		elapsed := int(state.Diagnostics.Online().Seconds())
		detail = fmt.Sprintf("%02d:%02d:%02d", elapsed/3600, elapsed/60%60, elapsed%60)
		if ui.networkMode(state) == controller.ModeManual {
			detail, interactive = "查看代理端口", true
		}
		if ui.issue != "" {
			lamp = 0xffb83a
			detail, interactive = "查看连接警告", true
			if state.ProxyIssue != nil {
				detail = "系统代理设置失败"
			}
		}
	default:
		if ui.recovering {
			status = "检查代理中"
		} else if ui.issue != "" {
			status, detail, interactive, lamp = "连接失败", "查看错误详情", true, 0xff5429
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
			if errors.Is(state.Err, context.DeadlineExceeded) {
				detail = "连接超时"
			}
		}
	}
	f.issue = ui.issue
	f.status, f.detail, f.interactive, f.lamp, f.travel = status, detail, interactive, lamp, travel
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
