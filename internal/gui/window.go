// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/state"
)

const (
	appTitle        = "HUST Connect"
	manualMode      = "Manual proxy"
	systemProxyMode = "System proxy"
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
	app              fyne.App
	window           fyne.Window
	frame            *clientFrame
	controller       sessionController
	ctx              context.Context
	dispatch         func(func())
	recovering       bool
	stopping         bool
	quitting         bool
	closeToTray      bool
	closeSettings    func()
	tunnelServerName string

	status      *widget.Label
	mode        *widget.Label
	session     *widget.Label
	issue       *widget.Label
	power       *powerButton
	powerArt    *canvas.Image
	action      *widget.Button
	settings    *widget.Button
	tray        *fyne.Menu
	home        *fyne.Container
	trayItem    *fyne.MenuItem
	logView     *widget.Label
	logBackdrop *canvas.Rectangle
	logs        []string
	last        controller.Status
	lastErr     string
	lastWarning string
}

// Run displays the window and owns the session until the desktop app exits.
func Run(app fyne.App, session sessionController, tunnelServerName string, selfDrawn bool) {
	ctx, cancel := context.WithCancel(context.Background())
	ui := newSessionWindow(ctx, app, session, fyne.Do, selfDrawn)
	ui.tunnelServerName = tunnelServerName
	ui.window.SetOnClosed(cancel)
	recovered := ui.recoverSystemProxy(controller.RecoverSystemProxyOnStartup)
	go ui.watch()
	ui.window.ShowAndRun()
	// An OS-level quit can end the event loop without using the window or tray action.
	cancel()
	_ = session.Stop(context.Background())
	<-recovered
}

func newSessionWindow(ctx context.Context, app fyne.App, session sessionController, dispatch func(func()), selfDrawn bool) *sessionWindow {
	look := desktopTheme{Theme: theme.DefaultTheme()}
	app.Settings().SetTheme(look)
	app.SetIcon(appIcon)
	ui := &sessionWindow{app: app, controller: session, ctx: ctx, dispatch: dispatch}
	if driver, ok := app.Driver().(desktop.Driver); selfDrawn && ok {
		ui.window = driver.CreateSplashWindow()
		ui.window.SetTitle(appTitle)
	} else {
		ui.window = app.NewWindow(appTitle)
		selfDrawn = false
	}
	ui.status = widget.NewLabelWithStyle("", fyne.TextAlignCenter, fyne.TextStyle{Bold: true})
	ui.status.SizeName = desktopStatusSize
	ui.mode = widget.NewLabel("")
	ui.session = widget.NewLabel("")
	ui.issue = widget.NewLabel("")
	ui.issue.SizeName = desktopDetailSize
	ui.issue.Importance = widget.DangerImportance
	ui.issue.Wrapping = fyne.TextWrapWord
	ui.issue.Alignment = fyne.TextAlignCenter
	ui.issue.Hide()
	ui.power = &powerButton{Button: widget.Button{OnTapped: ui.toggle, Importance: widget.LowImportance}}
	ui.power.ExtendBaseWidget(ui.power)
	ui.powerArt = canvas.NewImageFromResource(powerIdle)
	ui.powerArt.FillMode = canvas.ImageFillContain
	ui.action = widget.NewButton("Connect", ui.toggle)
	ui.action.Importance = widget.HighImportance
	ui.settings = widget.NewButtonWithIcon("Settings", settingsIcon, ui.showSettings)
	logs := widget.NewButtonWithIcon("Logs", logsIcon, ui.showLogs)
	ui.settings.Importance, logs.Importance = widget.LowImportance, widget.LowImportance
	subtitle := canvas.NewText("华中科技大学 · Campus VPN", look.Color(theme.ColorNamePlaceHolder, app.Settings().ThemeVariant()))
	subtitle.Alignment = fyne.TextAlignCenter
	subtitle.TextSize = look.Size(desktopDetailSize)
	subtitle.FontSource = subtitleFont
	app.Settings().AddListener(func(settings fyne.Settings) {
		dispatch(func() {
			if ctx.Err() != nil {
				return
			}
			variant := settings.ThemeVariant()
			subtitle.Color = look.Color(theme.ColorNamePlaceHolder, variant)
			subtitle.Refresh()
			if ui.logBackdrop != nil {
				ui.logBackdrop.FillColor = look.Color(desktopStage, variant)
				ui.logBackdrop.Refresh()
			}
			if ui.frame != nil {
				ui.frame.updateTheme(settings)
			}
		})
	})
	gateway, _, _ := strings.Cut(controller.DefaultGateway, ":")
	ui.home = container.New(homeLayout{},
		container.NewStack(container.NewThemeOverride(ui.power, powerTheme{look}), ui.powerArt),
		container.NewCenter(ui.status), container.NewCenter(subtitle), ui.action, ui.issue,
		widget.NewSeparator(),
		detailRow(gatewayIcon, "Gateway", widget.NewLabel(gateway)),
		detailRow(routingIcon, "Routing", widget.NewLabel("Campus resources")),
		detailRow(networkIcon, "Network mode", ui.mode),
		detailRow(sessionIcon, "Session", ui.session),
		widget.NewSeparator(),
		container.NewThemeOverride(logs, footerTheme{look}), container.NewThemeOverride(ui.settings, footerTheme{look}),
	)
	ui.window.SetPadded(false)
	if selfDrawn {
		ui.frame = newClientFrame(ui.home, ui.closeWindow, frameMinimizer(ui.window), app.Settings())
		ui.window.SetContent(ui.frame.Container)
	} else {
		ui.window.SetContent(ui.home)
	}
	ui.window.Resize(ui.window.Content().MinSize())
	ui.window.CenterOnScreen()
	ui.window.SetCloseIntercept(ui.closeWindow)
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
		ui.dispatch(func() {
			if ui.ctx.Err() == nil {
				ui.render()
			}
		})
		select {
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
			if ui.ctx.Err() != nil {
				return
			}
			ui.recovering = false
			ui.render()
			if err != nil {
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
	ui.issue.SetText("")
	ui.issue.Hide()
	ui.home.Refresh()
	ui.lastErr = ""
	ui.lastWarning = ""
	err = ui.controller.Start(ui.ctx, controller.Options{
		Gateway: controller.DefaultGateway, SOCKSAddr: controller.DefaultSOCKSAddr, HTTPAddr: controller.DefaultHTTPAddr,
		StateFile: stateFile, LoginMethod: hustauth.LoginMethod(""), ChallengeHandler: handler,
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
			if ui.ctx.Err() != nil {
				return
			}
			ui.stopping = false
			if err != nil {
				ui.quitting = false
				ui.render()
				message := systemProxyIssue(err)
				if errors.Is(err, controller.ErrSystemProxyConflict) && !errors.Is(err, controller.ErrSystemProxyRestore) {
					message = "Could not restore the previous system proxy. Check your desktop proxy settings."
				}
				if errors.Is(err, controller.ErrDesktopTUN) {
					message = connectionIssue(err)
				} else if message == "" {
					message = "Could not stop the connection. Try again."
				}
				if ui.issue.Text != message {
					ui.showIssue(message)
				}
				ui.window.Show()
				return
			}
			if ui.quitting {
				ui.app.Quit()
				return
			}
			ui.render()
		})
	}()
}

func (ui *sessionWindow) quit() {
	if ui.quitting {
		return
	}
	ui.quitting = true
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
	if state.EffectiveMode != "" {
		mode = state.EffectiveMode
	}
	if ui.stopping {
		state.Status = controller.Disconnecting
	}
	status, action, detail := "Disconnected", "Connect", "Not connected"
	icon, emphasis := powerIdle, widget.MediumImportance
	buttonStyle := widget.HighImportance
	switch state.Status {
	case controller.Connecting:
		status, action, detail = "Connecting", "Cancel", "Restoring or signing in"
		if mode == controller.ModeTUN {
			detail = "Signing in or preparing TUN"
		}
	case controller.Connected:
		status, action, detail = "Connected", "Disconnect", "Authenticated"
		if mode == controller.ModeTUN {
			detail = "Campus traffic routed through TUN"
		} else if state.Mode == controller.ModeSystemProxy && mode == controller.ModeManual {
			detail = "Local proxy: HTTP " + controller.DefaultHTTPAddr + " / SOCKS5 " + controller.DefaultSOCKSAddr
		}
		icon, emphasis, buttonStyle = powerActive, widget.SuccessImportance, widget.MediumImportance
	case controller.Disconnecting:
		status, action, detail = "Disconnecting", "Disconnecting…", "Stopping session"
		buttonStyle = widget.MediumImportance
	}
	if ui.recovering {
		status = "Checking system proxy"
	}
	ui.status.Importance = emphasis
	ui.status.SetText(status)
	ui.mode.SetText(networkModeLabel(mode))
	ui.session.Importance = emphasis
	ui.session.SetText(detail)
	ui.powerArt.Resource = icon
	ui.powerArt.Refresh()
	ui.power.label = action
	ui.action.Importance = buttonStyle
	ui.action.SetText(action)
	if ui.recovering || state.Status == controller.Disconnecting {
		ui.action.Disable()
		ui.power.Disable()
	} else {
		ui.action.Enable()
		ui.power.Enable()
	}
	if ui.tray != nil && (ui.trayItem.Label != action || ui.trayItem.Disabled != ui.action.Disabled()) {
		ui.trayItem.Label = action
		ui.trayItem.Disabled = ui.action.Disabled()
		ui.tray.Refresh()
	}
	if ui.last != state.Status {
		ui.log(status)
		ui.last = state.Status
	}
	if state.ProxyIssue != nil && state.Status == controller.Connected {
		message := systemProxyIssue(state.ProxyIssue)
		if errors.Is(state.ProxyIssue, controller.ErrSystemProxyRestore) {
			message = "Local proxy is available; system proxy cleanup is incomplete. Check your desktop proxy settings."
		}
		if message != "" && message != ui.lastWarning {
			ui.showIssue(message)
			ui.lastWarning = message
		}
	} else if state.Status == controller.Disconnected && ui.lastWarning != "" {
		if ui.issue.Text == ui.lastWarning {
			ui.issue.SetText("")
			ui.issue.Hide()
			ui.home.Refresh()
		}
		ui.lastWarning = ""
	}
	if state.Err != nil && state.Status == controller.Disconnected {
		if message := connectionIssue(state.Err); message != ui.lastErr {
			ui.showIssue(message)
			ui.lastErr = message
		}
	}
}

func connectionIssue(err error) string {
	if message := systemProxyIssue(err); message != "" {
		return message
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
	case errors.Is(err, controller.ErrDesktopTUN):
		return err.Error()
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
	if errors.As(err, &setup) {
		switch setup.Stage {
		case atrust.SetupGateway:
			return "Could not read the VPN gateway configuration. Check your network and retry."
		case atrust.SetupSignIn:
			if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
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
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()) {
		return "The connection timed out. Check your network and retry."
	}
	return "Connection ended with an error. Check your network and sign-in, then retry."
}

func systemProxyIssue(err error) string {
	switch {
	case errors.Is(err, controller.ErrProxyRecoveryBlocked):
		return "Could not safely recover the previous system proxy before sign-in. Check your desktop proxy settings."
	case errors.Is(err, controller.ErrSystemProxyRestore):
		return "Could not restore the previous system proxy. Check your desktop proxy settings."
	case errors.Is(err, controller.ErrSystemProxyApply):
		return "Signed in, but could not enable the system proxy. Local proxy is available."
	case errors.Is(err, controller.ErrSystemProxyPrepare):
		return "Could not prepare the system proxy before sign-in. Local proxy is available."
	case errors.Is(err, controller.ErrSystemProxyActive):
		return "Another HUST Connect session is using the system proxy. Disconnect it and retry."
	case errors.Is(err, controller.ErrSystemProxyConflict):
		return "System proxy settings changed outside HUST Connect. Check your desktop proxy settings and retry."
	case errors.Is(err, controller.ErrSystemProxyUnavailable):
		return "Could not access the system proxy. Check your desktop proxy settings or choose Manual proxy in Settings."
	default:
		return ""
	}
}

func (ui *sessionWindow) showIssue(message string) {
	ui.issue.SetText(message)
	ui.issue.Show()
	ui.home.Refresh()
	if size, min := ui.window.Canvas().Size(), ui.window.Content().MinSize(); size.Height < min.Height {
		ui.window.Resize(fyne.NewSize(size.Width, min.Height))
	}
	ui.log(message)
}

func (ui *sessionWindow) log(event string) {
	if len(ui.logs) == maxLogLines {
		copy(ui.logs, ui.logs[1:])
		ui.logs = ui.logs[:maxLogLines-1]
	}
	ui.logs = append(ui.logs, time.Now().Format("15:04:05 ")+event)
	if ui.logView != nil {
		ui.logView.SetText(strings.Join(ui.logs, "\n"))
	}
}
