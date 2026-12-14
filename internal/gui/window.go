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
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"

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
	networkModeKey  = "network-mode"
	loginKey        = "login-mode"
	browserKey      = "browser-executable"
	maxLogLines     = 500
)

type sessionController interface {
	Start(context.Context, controller.Options) error
	Stop(context.Context) error
	State() controller.Snapshot
	Changed() <-chan struct{}
}

type sessionWindow struct {
	app    fyne.App
	window fyne.Window

	controller       sessionController
	ctx              context.Context
	dispatch         func(func())
	recovering       bool
	stopping         bool
	quitting         bool
	closeToTray      bool
	closeSettings    func()
	tunnelServerName string

	status                      *widget.Label
	mode                        *widget.Label
	session                     *widget.Label
	issue                       string
	detail                      *widget.Button
	power, settings, modeButton *iconButton
	thumb                       *canvas.Image
	slideAnim                   *fyne.Animation
	target                      float32
	lamp                        *canvas.Circle
	shell                       *canvas.LinearGradient
	art                         map[*canvas.Image]string
	skin                        string
	tray                        *fyne.Menu
	home                        *fyne.Container
	trayItem                    *fyne.MenuItem
	logView                     *widget.Label
	logBackdrop                 *canvas.Rectangle
	logs                        []string
	last                        controller.Status
	lastHealth                  controller.Health
}

// Run displays the window and owns the session until the desktop app exits.
func Run(app fyne.App, session sessionController, tunnelServerName string) error {
	ctx, cancel := context.WithCancel(context.Background())
	root := filepath.FromSlash(app.Storage().RootURI().Path())
	if len(root) > 1 && root[0] == filepath.Separator && filepath.VolumeName(root[1:]) != "" {
		root = root[1:]
	}
	old := filepath.Join(filepath.Dir(root), "io.github.hikaede.hust-connect", "preferences.json")
	migrated := importPreferences(app.Preferences(), old)
	ui := newSessionWindow(ctx, app, session, fyne.Do)
	if migrated {
		ui.showIssue("Imported desktop settings. Check the network mode and browser in Settings before connecting.")
	}
	ui.tunnelServerName = tunnelServerName
	if tunnelServerName == "" {
		ui.logAt(log.Warn, "Tunnel TLS verification disabled")
	} else {
		ui.log("Tunnel TLS verification required")
	}
	ui.window.SetOnClosed(cancel)
	recovered := ui.recoverSystemProxy(systemproxy.RecoverOnStartup)
	go ui.watch()
	ui.window.ShowAndRun()
	// An OS-level quit can end the event loop without using the window or tray action.
	cancel()
	err := stopOnExit(session)
	<-recovered
	return err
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

func newSessionWindow(ctx context.Context, app fyne.App, session sessionController, dispatch func(func())) *sessionWindow {

	app.SetIcon(appIcon)
	ui := &sessionWindow{app: app, controller: session, ctx: ctx}
	ui.dispatch = func(update func()) {
		dispatch(func() {
			if ctx.Err() == nil {
				update()
			}
		})
	}
	ui.window = app.NewWindow(appTitle)
	ui.buildHome()
	ui.window.SetCloseIntercept(ui.closeWindow)
	ui.window.Canvas().SetOnTypedKey(func(k *fyne.KeyEvent) {
		if k.Name == fyne.KeyEscape && ui.closeSettings != nil {
			ui.closeSettings()
		}
	})
	ui.window.Canvas().AddShortcut(&desktop.CustomShortcut{KeyName: fyne.KeyQ, Modifier: fyne.KeyModifierControl}, func(fyne.Shortcut) { ui.quit() })
	if tray, ok := app.(desktop.App); ok {
		ui.trayItem = fyne.NewMenuItem("Connect", ui.toggle)
		quit := fyne.NewMenuItem("Quit", ui.quit)
		quit.IsQuit = true
		if runtime.GOOS == "darwin" {
			ui.window.SetMainMenu(fyne.NewMainMenu(fyne.NewMenu(appTitle, quit)))
		}
		ui.tray = fyne.NewMenu(appTitle, fyne.NewMenuItem("Show", ui.window.Show), ui.trayItem,
			fyne.NewMenuItem("Keep in tray", ui.keepInTray), fyne.NewMenuItemSeparator(), quit)
		tray.SetSystemTrayIcon(appIcon)
		tray.SetSystemTrayMenu(ui.tray)
	}
	ui.log("Desktop ready, build " + buildRevision())
	ui.log("Platform " + runtime.GOOS)
	if runtime.GOOS == "linux" {
		switch os.Getenv("FYNE_PLATFORM") {
		case "wayland", "x11":
			ui.log("Display preference " + os.Getenv("FYNE_PLATFORM"))
		}
	}
	ui.render()
	return ui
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
	if ui.closeSettings != nil {
		ui.closeSettings()
	}
	stateFile, err := state.DefaultPath()
	if err != nil {
		ui.showIssue("Could not find the local session directory.")
		return
	}
	prefs := ui.app.Preferences()
	handler, err := hustauth.NewDesktopHandler(prefs.StringWithFallback(loginKey, "browser"), 0, prefs.String(browserKey), ui.showQR)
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
				ui.app.Quit()
				return
			}
			ui.quitting = false
			ui.render()
			if err != nil {
				ui.showIssue(connectionIssue(err))
				ui.window.Show()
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
		ui.app.Quit()
		return
	}
	ui.stop()
}

func (ui *sessionWindow) keepInTray() {
	if !ui.quitting {
		// A tray action confirms that the user can reach the menu on this desktop.
		ui.closeToTray = true
		ui.window.Hide()
	}
}

func (ui *sessionWindow) closeWindow() {
	if ui.closeToTray && !ui.quitting {
		ui.window.Hide()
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
	if next := networkModeLabel(mode); next != ui.mode.Text {
		ui.mode.SetText(next)
	}
	ui.power.label = action
	if ui.recovering || state.Status == controller.Disconnecting {
		ui.power.Disable()
	} else {
		ui.power.Enable()
	}
	if ui.tray != nil && (ui.trayItem.Label != action || ui.trayItem.Disabled != ui.power.Disabled()) {
		ui.trayItem.Label = action
		ui.trayItem.Disabled = ui.power.Disabled()
		ui.tray.Refresh()
	}
	if ui.last != state.Status {
		// Read-only settings reflect a snapshot. Dismiss it on transition
		// so a fallback or disconnect cannot leave obsolete ports on screen.
		if ui.closeSettings != nil {
			ui.closeSettings()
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
	ui.updateFace(state)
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
	ui.updateFace(ui.controller.State())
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

func (ui *sessionWindow) slide(travel float32) {
	if ui.target == travel {
		return
	}
	ui.target = travel
	if ui.slideAnim != nil {
		ui.slideAnim.Stop()
	}
	dest := fyne.NewPos(93+travel, ui.thumb.Position().Y)
	if !ui.app.Settings().ShowAnimations() {
		ui.thumb.Move(dest)
		return
	}
	ui.slideAnim = canvas.NewPositionAnimation(ui.thumb.Position(), dest, 180*time.Millisecond, ui.thumb.Move)
	ui.slideAnim.Start()
}

func (ui *sessionWindow) updateFace(state controller.Snapshot) {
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
	if ui.status.Text != status {
		ui.status.SetText(status)
	}
	if ui.lamp.FillColor != rgb(lamp) {
		ui.lamp.FillColor = rgb(lamp)
		ui.lamp.Refresh()
	}
	ui.slide(travel)
	if interactive {
		ui.session.Hide()
		if text := detail + "  ›"; ui.detail.Text != text {
			ui.detail.SetText(text)
		}
		ui.detail.Show()
	} else {
		ui.detail.Hide()
		if ui.session.Text != detail {
			ui.session.SetText(detail)
		}
		ui.session.Show()
	}
}

func (ui *sessionWindow) log(event string) { ui.logAt(log.Info, event) }

func (ui *sessionWindow) logAt(level log.Level, event string) {
	if len(ui.logs) == maxLogLines {
		copy(ui.logs, ui.logs[1:])
		ui.logs = ui.logs[:maxLogLines-1]
	}
	ui.logs = append(ui.logs, log.Line(level, "gui", event))
	if ui.logView != nil {
		ui.logView.SetText(strings.Join(ui.logs, "\n"))
	}
}
