// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"encoding/json"
	"errors"
	"image"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

func TestConnectionIssueShowsStageWithoutErrorDetails(t *testing.T) {
	sensitive := errors.New("private fixture credentials")
	cases := []struct {
		err  error
		want string
	}{
		{errors.Join(atrust.ErrInvalidClientData, sensitive), "Rename client-data.json"},
		{&atrust.SetupError{Stage: atrust.SetupGateway, Err: sensitive}, "gateway configuration"},
		{&atrust.SetupError{Stage: atrust.SetupSignIn, Err: sensitive}, "Campus sign-in failed"},
		{&atrust.SetupError{Stage: atrust.SetupResources, Err: sensitive}, "campus resource settings"},
		{&atrust.SetupError{Stage: atrust.SetupTunnel, Err: sensitive}, "address assignment"},
		{&atrust.SetupError{Stage: atrust.SetupTunnel, Err: &atrust.NodeProbeError{}}, "usable tunnel node address"},
		{errors.Join(hustauth.ErrBrowserStart, sensitive), "temporary sign-in browser"},
		{errors.Join(controller.ErrSystemProxyApply, sensitive), "enable the system proxy"},
	}
	for _, tc := range cases {
		if got := connectionIssue(tc.err); !strings.Contains(got, tc.want) || strings.Contains(got, sensitive.Error()) {
			t.Errorf("issue = %q, must include %q and omit error details", got, tc.want)
		}
	}
}

func TestSessionWindow(t *testing.T) {
	ui, session, events := fakeWindow(t)
	app := ui.app.(*quitApp)

	waitForAction := func(action string) {
		waitFor(t, events, func() bool { return ui.action.Text == action })
	}
	stop := func() {
		waitForAction("Disconnecting…")
		if !ui.action.Disabled() || !ui.power.Disabled() {
			t.Fatal("session controls enabled during cleanup")
		}
		select {
		case <-session.stopStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("controller did not receive Stop")
		}
		session.stopRelease <- struct{}{}
	}

	waitForAction("Connect")
	test.Tap(ui.action)
	waitForAction("Cancel")
	session.publish(controller.Snapshot{Status: controller.Connecting, Diagnostics: controller.Diagnostics{Stage: "probe"}})
	waitFor(t, events, func() bool { return ui.session.Text == "Selecting VPN nodes" })
	test.Tap(ui.power)
	stop()
	waitForAction("Connect")

	test.Tap(ui.action)
	session.publish(controller.Snapshot{Status: controller.Connected})
	waitForAction("Disconnect")
	if ui.session.Text != "Authenticated" {
		t.Fatalf("connected session text = %q", ui.session.Text)
	}
	test.Tap(ui.settings)
	if overlay := ui.window.Canvas().Overlays().Top(); overlay == nil {
		t.Fatal("proxy addresses were inaccessible while connected")
	} else {
		test.Tap(findButton(t, overlay, "Close"))
	}
	test.Tap(ui.action)
	stop()
	waitForAction("Connect")

	test.Tap(ui.action)
	failure := controller.Snapshot{Status: controller.Disconnected, Err: errors.New("private OAuth response")}
	session.publish(failure)
	waitForAction("Connect")
	if ui.issue.Text == "" || strings.Contains(ui.issue.Text+strings.Join(ui.logs, "\n"), "private OAuth response") {
		t.Fatal("connection error was missing or displayed raw authentication data")
	}
	test.Tap(ui.action)
	if ui.issue.Text != "" {
		t.Fatal("previous connection error carried to the next attempt")
	}
	session.publish(controller.Snapshot{Status: controller.Connected})
	waitForAction("Disconnect")
	session.publish(failure)
	waitForAction("Connect")
	if ui.session.Text != "Not connected" || ui.issue.Text == "" {
		t.Fatal("session loss did not return the window to a retryable state")
	}

	test.Tap(ui.action)
	ui.closeWindow()
	if app.quit {
		t.Fatal("quit ran before controller cleanup")
	}
	stop()
	waitFor(t, events, func() bool { return app.quit })
}

func TestTunnelServerNamePassedToController(t *testing.T) {
	ui, session, _ := fakeWindow(t)
	ui.tunnelServerName = "vpn.example.test"
	test.Tap(ui.settings)
	overlay := ui.window.Canvas().Overlays().Top()
	findObject(t, overlay, "tunnel TLS policy", func(label *widget.Label) bool { return label.Text == "Required" })
	test.Tap(findButton(t, overlay, "Cancel"))
	test.Tap(ui.action)
	if got := session.tunnelServerName; got != ui.tunnelServerName {
		t.Fatalf("controller TLS name = %q, want %q", got, ui.tunnelServerName)
	}
}

func TestReferenceWindowLayoutAndPowerTarget(t *testing.T) {
	ui, session, _ := fakeWindow(t)
	if size := ui.window.Canvas().Size(); size != fyne.NewSize(340, 474) {
		t.Fatalf("window content size = %v", size)
	}
	if size := ui.action.Size(); size != fyne.NewSize(184, 36) {
		t.Fatalf("main button size = %v", size)
	}
	test.TapCanvas(ui.window.Canvas(), fyne.NewPos(170, 82))
	if session.State().Status != controller.Connecting {
		t.Fatal("power artwork blocked clicks on the connection control")
	}
	ui.showIssue("Could not verify the VPN server certificate. Check your network and system clock.")
	settings := ui.home.Objects[len(ui.home.Objects)-1]
	if bottom := settings.Position().Y + settings.Size().Height; bottom > ui.window.Canvas().Size().Height {
		t.Fatal("error message pushed the settings button out of the window")
	}
}

func TestClientFrameUsesReferenceSizeAndWindowControls(t *testing.T) {
	ui, _, _ := fakeWindow(t)
	var closed, minimized bool
	ui.frame = newClientFrame(ui.home, func() { closed = true }, func() { minimized = true }, ui.app.Settings())
	ui.window.SetContent(ui.frame.Container)
	ui.window.Resize(ui.frame.MinSize())
	if size := ui.window.Canvas().Size(); size != fyne.NewSize(340, 510) {
		t.Fatalf("window with client frame = %v", size)
	}
	if pos := ui.home.Position(); pos != fyne.NewPos(0, 36) {
		t.Fatalf("content starts at %v, want it below the title bar", pos)
	}
	test.TapCanvas(ui.window.Canvas(), fyne.NewPos(319, 18))
	test.TapCanvas(ui.window.Canvas(), fyne.NewPos(296, 18))
	if !closed || !minimized {
		t.Fatalf("close invoked = %t, minimize invoked = %t", closed, minimized)
	}
}

func TestNetworkMode(t *testing.T) {
	ui, session, events := fakeWindow(t)
	if ui.mode.Text != manualMode {
		t.Fatalf("default network mode = %q", ui.mode.Text)
	}
	settings := ui.window.Canvas().Overlays()
	modeSelect := func() *widget.Select {
		return findObject(t, settings.Top(), "network mode", func(selectBox *widget.Select) bool {
			return len(selectBox.Options) >= 2 && selectBox.Options[0] == manualMode
		})
	}
	test.Tap(ui.settings)
	modeSelect().SetSelected(systemProxyMode)
	test.Tap(findButton(t, settings.Top(), "Save"))
	if ui.mode.Text != systemProxyMode || ui.preferredNetworkMode() != controller.ModeSystemProxy {
		t.Fatal("system proxy selection was not saved")
	}

	test.Tap(ui.settings)
	if modeSelect().Selected != systemProxyMode {
		t.Fatal("settings did not reopen with the saved mode")
	}
	modeSelect().SetSelected(manualMode)
	ui.trayItem.Action()
	if session.State().Mode != controller.ModeSystemProxy {
		t.Fatal("Start did not receive the saved mode")
	}
	if settings.Top() != nil || ui.preferredNetworkMode() != controller.ModeSystemProxy {
		t.Fatal("tray Connect did not close Settings and preserve the saved mode")
	}
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeSystemProxy})
	waitFor(t, events, func() bool { return ui.session.Text == "Authenticated" })
	test.Tap(ui.settings)
	if selectBox := modeSelect(); !selectBox.Disabled() || selectBox.Selected != systemProxyMode {
		t.Fatal("Settings did not display the active system proxy mode as read-only")
	}
	test.Tap(findButton(t, settings.Top(), "Close"))

	session.publish(controller.Snapshot{Status: controller.Disconnected, Err: systemproxy.ErrUnavailable})
	waitFor(t, events, func() bool { return ui.action.Text == "Connect" })
	if ui.mode.Text != systemProxyMode || !strings.Contains(ui.issue.Text, "Manual proxy in Settings") {
		t.Fatal("system proxy failure did not preserve the selected mode and explain how to change it")
	}
}

func TestDesktopTUNMode(t *testing.T) {
	if !platform.Supported {
		t.Skip("desktop TUN is available on Linux")
	}
	ui, session, events := fakeWindow(t)
	settings := ui.window.Canvas().Overlays()
	test.Tap(ui.settings)
	network := findObject(t, settings.Top(), "network mode", func(selectBox *widget.Select) bool {
		return len(selectBox.Options) == 3 && selectBox.Options[2] == tunMode
	})
	network.SetSelected(tunMode)
	findObject(t, settings.Top(), "disabled proxy", func(label *widget.Label) bool { return label.Text == "Off" })
	test.Tap(findButton(t, settings.Top(), "Save"))
	test.Tap(ui.action)
	if session.State().Mode != controller.ModeTUN {
		t.Fatal("Connect did not receive the saved TUN mode")
	}
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeTUN})
	waitFor(t, events, func() bool { return ui.session.Text == "TUN active" })
}

func TestStartupProxyRecovery(t *testing.T) {
	ui, session, events := fakeWindow(t)
	finish := make(chan struct{})
	ui.recoverSystemProxy(func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-finish:
			return errors.Join(systemproxy.ErrConflict, errors.New("private proxy settings"))
		}
	})
	if !ui.action.Disabled() || !ui.trayItem.Disabled {
		t.Fatal("connection actions were enabled during recovery")
	}
	ui.toggle()
	if session.State().Status != controller.Disconnected {
		t.Fatal("connection started before recovery completed")
	}
	close(finish)
	waitFor(t, events, func() bool { return !ui.action.Disabled() })
	if !strings.Contains(ui.issue.Text, "Check your desktop proxy settings") ||
		strings.Contains(ui.issue.Text+strings.Join(ui.logs, "\n"), "private proxy settings") {
		t.Fatal("startup recovery did not report an actionable, sanitized error")
	}
}

func TestWindowShowsEffectiveProxyModeAndSanitizedWarning(t *testing.T) {
	ui, session, events := fakeWindow(t)
	fallback := controller.Snapshot{
		Status: controller.Connected, Mode: controller.ModeSystemProxy, EffectiveMode: controller.ModeManual,
		ProxyIssue: errors.Join(controller.ErrSystemProxyApply, errors.New("private proxy settings")),
	}
	session.publish(fallback)
	waitFor(t, events, func() bool { return strings.Contains(ui.issue.Text, "Local proxy is available") })
	if ui.status.Text != "Connected" || ui.mode.Text != manualMode || ui.session.Text != "Manual fallback" ||
		strings.Contains(ui.issue.Text+strings.Join(ui.logs, "\n"), "private proxy settings") {
		t.Fatalf("unexpected fallback UI: %s %s %s %s", ui.status.Text, ui.mode.Text, ui.session.Text, ui.issue.Text)
	}
	warning := ui.issue.Text
	fallback.Health.DNSFailed = true
	session.publish(fallback)
	waitFor(t, events, func() bool { return strings.Contains(ui.issue.Text, "VPN DNS") })
	fallback.Health.DNSFailed = false
	session.publish(fallback)
	waitFor(t, events, func() bool { return ui.issue.Text == warning })
	if row := ui.home.Objects[9]; row.MinSize().Width > row.Size().Width {
		t.Fatalf("session row needs %v, available %v", row.MinSize(), row.Size())
	}
	test.Tap(ui.settings)
	overlay := ui.window.Canvas().Overlays().Top()
	findObject(t, overlay, "effective mode", func(box *widget.Select) bool { return box.Disabled() && box.Selected == manualMode })
	for _, want := range []string{controller.DefaultHTTPAddr, controller.DefaultSOCKSAddr, "Requested System proxy", "Not verified"} {
		findObject(t, overlay, want, func(label *widget.Label) bool { return strings.Contains(label.Text, want) })
	}
	session.publish(controller.Snapshot{Status: controller.Disconnected, Mode: controller.ModeSystemProxy})
	waitFor(t, events, func() bool { return !ui.issue.Visible() })
	if ui.window.Canvas().Overlays().Top() != nil {
		t.Fatal("stale read-only settings remained open after disconnect")
	}
}

func TestQuitReportsProxyRestoreFailure(t *testing.T) {
	ui, session, events := fakeWindow(t)
	session.stopErr = systemproxy.ErrConflict
	test.Tap(ui.action)
	ui.closeWindow()
	select {
	case <-session.stopStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("controller did not receive Stop")
	}
	session.stopRelease <- struct{}{}
	waitFor(t, events, func() bool { return !ui.stopping })
	if ui.app.(*quitApp).quit || ui.quitting || !strings.Contains(ui.issue.Text, "Check your desktop proxy settings") {
		t.Fatal("quit hid the proxy restore failure")
	}
}

func TestCloseToTrayRequiresOptIn(t *testing.T) {
	ui, session, events := fakeWindow(t)
	app := ui.app.(*quitApp)
	test.Tap(ui.action)
	session.publish(controller.Snapshot{Status: controller.Connected})
	waitFor(t, events, func() bool { return ui.trayItem.Label == "Disconnect" })
	for _, item := range app.tray.Items {
		if item.Label == "Keep in tray" {
			item.Action()
		}
	}
	ui.window.Show()
	ui.closeWindow()
	if ui.quitting || ui.stopping || session.State().Status != controller.Connected {
		t.Fatal("closing after tray opt-in stopped the session")
	}
}

func TestQRDialog(t *testing.T) {
	ui, session, events := fakeWindow(t)
	test.Tap(ui.action)
	ctx, cancel := context.WithCancel(ui.ctx)
	defer cancel()
	dismiss, err := ui.showQR(ctx, image.NewGray(image.Rect(0, 0, 200, 200)))
	if err != nil {
		t.Fatal(err)
	}
	overlays := ui.window.Canvas().Overlays()
	waitFor(t, events, func() bool { return overlays.Top() != nil })
	test.Tap(findButton(t, overlays.Top(), "Cancel sign-in"))
	select {
	case <-session.stopStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("QR cancel did not stop the controller")
	}
	cancel()
	dismiss()
	session.stopRelease <- struct{}{}
	waitFor(t, events, func() bool { return overlays.Top() == nil && ui.action.Text == "Connect" })
}

func findButton(t *testing.T, root fyne.CanvasObject, label string) *widget.Button {
	t.Helper()
	return findObject(t, root, label, func(button *widget.Button) bool { return button.Text == label })
}

func findObject[T fyne.CanvasObject](t *testing.T, root fyne.CanvasObject, label string, match func(T) bool) T {
	t.Helper()
	var pending = []fyne.CanvasObject{root}
	for len(pending) > 0 {
		object := pending[0]
		pending = pending[1:]
		if object, ok := object.(T); ok && match(object) {
			return object
		}
		switch object := object.(type) {
		case *fyne.Container:
			pending = append(pending, object.Objects...)
		case fyne.Widget:
			pending = append(pending, test.WidgetRenderer(object).Objects()...)
		}
	}
	t.Fatalf("missing %q control", label)
	var missing T
	return missing
}

type quitApp struct {
	fyne.App
	quit bool
	tray *fyne.Menu
}

func (app *quitApp) Quit() { app.quit = true }

func (app *quitApp) SetSystemTrayMenu(menu *fyne.Menu) { app.tray = menu }
func (app *quitApp) SetSystemTrayIcon(fyne.Resource)   {}
func (app *quitApp) SetSystemTrayWindow(fyne.Window)   {}

type fakeSession struct {
	tunnelServerName string
	mu               sync.Mutex
	current          controller.Snapshot
	changed          chan struct{}
	ctx              context.Context
	stopStarted      chan struct{}
	stopRelease      chan struct{}
	stopErr          error
}

func (session *fakeSession) Start(_ context.Context, options controller.Options) error {
	session.tunnelServerName = options.TunnelServerName
	session.publish(controller.Snapshot{Status: controller.Connecting, Mode: options.Mode})
	return nil
}

func (session *fakeSession) Stop(_ context.Context) error {
	session.publish(controller.Snapshot{Status: controller.Disconnecting})
	select {
	case <-session.ctx.Done():
		return session.ctx.Err()
	case session.stopStarted <- struct{}{}:
	}
	select {
	case <-session.ctx.Done():
		return session.ctx.Err()
	case <-session.stopRelease:
	}
	session.publish(controller.Snapshot{Status: controller.Disconnected, Err: session.stopErr})
	return session.stopErr
}

func (session *fakeSession) Changed() <-chan struct{} {
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.changed
}

func (session *fakeSession) State() controller.Snapshot {
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.current
}

func (session *fakeSession) publish(snapshot controller.Snapshot) {
	session.mu.Lock()
	defer session.mu.Unlock()
	session.current = snapshot
	close(session.changed)
	session.changed = make(chan struct{})
}

func fakeWindow(t *testing.T) (*sessionWindow, *fakeSession, <-chan func()) {
	t.Helper()
	session := &fakeSession{
		ctx: t.Context(), changed: make(chan struct{}), stopStarted: make(chan struct{}), stopRelease: make(chan struct{}),
	}
	ui, events := testWindow(t, session)
	return ui, session, events
}

func testWindow(t *testing.T, session sessionController) (*sessionWindow, <-chan func()) {
	t.Helper()
	ctx := t.Context()
	events := make(chan func(), 32)
	app := &quitApp{App: test.NewApp()}
	ui := newSessionWindow(ctx, app, session, func(event func()) {
		select {
		case events <- event:
		case <-ctx.Done():
		}
	}, false)
	ui.window.Show()
	go ui.watch()
	return ui, events
}

func waitFor(t *testing.T, events <-chan func(), ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for !ready() {
		select {
		case event := <-events:
			event()
		case <-deadline.C:
			t.Fatal("window state did not update")
		}
	}
}

type exitSession struct {
	controller.Controller
	state   controller.Snapshot
	stopErr error
}

func (s *exitSession) State() controller.Snapshot { return s.state }
func (s *exitSession) Stop(context.Context) error { return s.stopErr }

func TestExitCleanup(t *testing.T) {
	private := errors.New("private details")
	for _, tc := range []struct {
		mode controller.Mode
		stop error
		want string
	}{
		{controller.ModeSystemProxy, private, "system-proxy"},
		{controller.ModeTUN, errors.Join(context.Canceled, private), "TUN"},
		{controller.ModeManual, nil, ""},
		{controller.ModeManual, &controller.ConnectionCloseError{Err: private}, "Local connection"},
		{controller.ModeTUN, context.Canceled, ""},
	} {
		err := stopOnExit(&exitSession{state: controller.Snapshot{Mode: tc.mode}, stopErr: tc.stop})
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), private.Error())) {
			t.Errorf("exit error = %v, want %q", err, tc.want)
		}
	}
}

func TestHelperErrorNeverReachesSharedLogs(t *testing.T) {
	ui, session, events := fakeWindow(t)
	session.publish(controller.Snapshot{Status: controller.Disconnected, Mode: controller.ModeTUN, Err: errors.Join(platform.ErrDesktopTUN, errors.New("private 192.0.2.0/24 dev eth0"))})
	waitFor(t, events, func() bool { return ui.issue.Text != "" })
	if strings.Contains(ui.issue.Text+strings.Join(ui.logs, " "), "192.0.2.") {
		t.Fatal("helper output reached shareable log")
	}
}

func TestLegacyDesktopSettings(t *testing.T) {
	app := test.NewApp()
	defer app.Quit()
	prefs := app.Preferences()
	prefs.SetString(loginKey, "qr")
	dir := t.TempDir()
	path := filepath.Join(dir, "preferences.json")
	browser := filepath.Join(t.TempDir(), "browser")
	data, err := json.Marshal(map[string]string{loginKey: "browser", networkModeKey: "system-proxy", browserKey: browser, "extra": "ignored"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if !importPreferences(prefs, path) || prefs.String(loginKey) != "qr" || prefs.String(networkModeKey) != "system-proxy" || prefs.String(browserKey) != browser || prefs.String("extra") != "" {
		t.Fatal("old preferences not migrated selectively")
	}
	prefs.SetString(browserKey, "")
	if importPreferences(prefs, path) || prefs.String(browserKey) != "" {
		t.Fatal("migration overwrote current preference")
	}
}

func TestConnectedHealthRecovery(t *testing.T) {
	ui, session, events := fakeWindow(t)
	session.publish(controller.Snapshot{Status: controller.Connected, Health: controller.Health{HealthSnapshot: core.HealthSnapshot{UnavailableGroups: 1, DNSFailed: true, GatewayCheckFailed: true}}})
	waitFor(t, events, func() bool { return strings.Contains(ui.issue.Text, "VPN DNS") })
	if !strings.Contains(ui.issue.Text, "gateway identity check failed") || !strings.Contains(ui.issue.Text, "groups (1)") || ui.session.Text != "Authenticated" {
		t.Fatalf("health lost session state: %s, %s", ui.issue.Text, ui.session.Text)
	}
	session.publish(controller.Snapshot{Status: controller.Connected, Health: controller.Health{HealthSnapshot: core.HealthSnapshot{Refreshes: 1}}})
	waitFor(t, events, func() bool { return !ui.issue.Visible() })
	logs := strings.Join(ui.logs, " ")
	if !strings.Contains(logs, "Network checks recovered") || !strings.Contains(logs, "Session refreshed") {
		t.Fatal(logs)
	}
}
