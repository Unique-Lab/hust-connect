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
	"path/filepath"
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
	lastHealth  controller.Health
}

// Run displays the window and owns the session until the desktop app exits.
func Run(app fyne.App, session sessionController, tunnelServerName string, selfDrawn bool) error {
	ctx, cancel := context.WithCancel(context.Background())
	root := filepath.FromSlash(app.Storage().RootURI().Path())
	if len(root) > 1 && root[0] == filepath.Separator && filepath.VolumeName(root[1:]) != "" {
		root = root[1:]
	}
	old := filepath.Join(filepath.Dir(root), "io.github.hikaede.hust-connect", "preferences.json")
	migrated := importPreferences(app.Preferences(), old)
	ui := newSessionWindow(ctx, app, session, fyne.Do, selfDrawn)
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

func newSessionWindow(ctx context.Context, app fyne.App, session sessionController, dispatch func(func()), selfDrawn bool) *sessionWindow {
	look := desktopTheme{Theme: theme.DefaultTheme()}
	app.Settings().SetTheme(look)
	app.SetIcon(appIcon)
	ui := &sessionWindow{app: app, controller: session, ctx: ctx}
	ui.dispatch = func(update func()) {
		dispatch(func() {
			if ctx.Err() == nil {
				update()
			}
		})
	}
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
		ui.dispatch(func() {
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
	status, action, detail := "Disconnected", "Connect", "Not connected"
	icon, emphasis := powerIdle, widget.MediumImportance
	buttonStyle := widget.HighImportance
	switch state.Status {
	case controller.Connecting:
		status, action, detail = "Connecting", "Cancel", "Restoring or signing in"
		if mode == controller.ModeTUN {
			detail = "Preparing TUN"
		}
		switch state.Diagnostics.Stage {
		case "gateway":
			detail = "Contacting gateway"
		case "sign-in":
			detail = "Signing in"
		case "resources":
			detail = "Loading resources"
		case "probe":
			detail = "Selecting VPN nodes"
		case "tunnel":
			detail = "Opening tunnel"
		case "system-proxy":
			detail = "Applying system proxy"
		}
	case controller.Connected:
		status, action, detail = "Connected", "Disconnect", "Authenticated"
		if mode == controller.ModeTUN {
			detail = "TUN active"
		} else if state.Mode == controller.ModeSystemProxy && mode == controller.ModeManual {
			detail = "Manual fallback"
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
		// Read-only settings reflect a snapshot. Dismiss it on transition
		// so a fallback or disconnect cannot leave obsolete ports on screen.
		if ui.closeSettings != nil {
			ui.closeSettings()
		}
		ui.log(status + " (" + networkModeLabel(mode) + ")")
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
		ui.showIssue(strings.TrimSpace(controller.ProxyWarning(state.ProxyIssue) + " " + warning))
	case state.Status == controller.Disconnected && state.Err != nil:
		ui.showIssue(connectionIssue(state.Err))
	case ui.last == controller.Connected:
		ui.showIssue("")
	}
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
	if ui.issue.Text == message {
		return
	}
	ui.issue.SetText(message)
	if message == "" {
		ui.issue.Hide()
		ui.home.Refresh()
		return
	}
	ui.issue.Show()
	ui.home.Refresh()
	if size, min := ui.window.Canvas().Size(), ui.window.Content().MinSize(); size.Height < min.Height {
		ui.window.Resize(fyne.NewSize(size.Width, min.Height))
	}
	ui.logAt(log.Warn, message)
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
