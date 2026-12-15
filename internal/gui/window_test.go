// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"context"
	"errors"
	"image"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
	"github.com/egoist/mygo"
	native "github.com/egoist/mygo/ui"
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

	waitForAction := func(action string) {
		waitFor(t, events, func() bool { return ui.face.Peek().action == action })
	}
	stop := func() {
		waitForAction("Disconnecting…")
		if !ui.face.Peek().disabled {
			t.Fatal("session controls enabled during cleanup")
		}
		select {
		case <-session.stopStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("controller did not receive Stop")
		}
		starts, stops := session.calls()
		for i := 0; i < 3; i++ {
			ui.toggle()
			ui.trayToggle()
		}
		if s, st := session.calls(); s != starts || st != stops {
			t.Fatal("session restarted or stopped again during cleanup")
		}
		session.stopRelease <- struct{}{}
	}

	waitForAction("Connect")
	ui.power()
	waitForAction("Cancel")
	session.publish(controller.Snapshot{Status: controller.Connecting, Diagnostics: controller.Diagnostics{Stage: "probe"}})
	waitFor(t, events, func() bool { return ui.face.Peek().detail == "正在选择节点" })
	ui.power()
	stop()
	waitForAction("Connect")

	ui.power()
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeManual})
	waitForAction("Disconnect")
	if ui.face.Peek().travel != 86 {
		t.Fatal("thumb must travel between the two track end centers")
	}
	if ui.face.Peek().status != "已连接" {
		t.Fatalf("connected session text = %q", ui.face.Peek().detail)
	}
	ui.click(ui.face.Peek().detail + "  ›")
	ui.click("知道了")
	ui.power()
	stop()
	waitForAction("Connect")

	ui.power()
	failure := controller.Snapshot{Status: controller.Disconnected, Err: errors.New("private OAuth response")}
	session.publish(failure)
	waitForAction("Connect")
	if ui.issue == "" || strings.Contains(ui.issue+strings.Join(ui.logs, "\n"), "private OAuth response") {
		t.Fatal("connection error was missing or displayed raw authentication data")
	}
	ui.power()
	if ui.issue != "" {
		t.Fatal("previous connection error carried to the next attempt")
	}
	session.publish(controller.Snapshot{Status: controller.Connected})
	waitForAction("Disconnect")
	session.publish(failure)
	waitForAction("Connect")
	if ui.face.Peek().status != "连接失败" || ui.issue == "" {
		t.Fatal("session loss did not return the window to a retryable state")
	}

	ui.power()
	ui.quit()
	if ui.exited {
		t.Fatal("quit ran before controller cleanup")
	}
	stop()
	waitFor(t, events, func() bool { return ui.exited })
}

func TestTunnelServerNamePassedToController(t *testing.T) {
	ui, session, _ := fakeWindow(t)
	ui.tunnelServerName = "vpn.example.test"
	ui.click("设置")
	if !ui.HasText("已启用验证") {
		t.Fatal(ui.Texts())
	}
	ui.closeSettings()
	ui.power()
	if got := session.tunnelServerName; got != ui.tunnelServerName {
		t.Fatalf("controller TLS name = %q, want %q", got, ui.tunnelServerName)
	}
}

func TestReferenceWindowLayoutAndPowerTarget(t *testing.T) {
	ui, session, _ := fakeWindow(t)
	if windowHeight != 444 {
		t.Fatal("unexpected framed height", windowHeight)
	}
	for _, x := range []float32{34, 140, 250, 283, 318} {
		if ui.DragRegionAt(native.Point{X: x, Y: 34}) != (x < 266) {
			t.Fatalf("incorrect drag region at x=%v", x)
		}
	}
	ui.ClickAt(native.Point{X: 283, Y: 34})
	if !ui.minimized {
		t.Fatal("minimize was not delivered")
	}
	ui.ClickAt(native.Point{X: 176, Y: titleHeight + 164})
	if session.State().Status != controller.Connecting {
		t.Fatal("power target missed")
	}
	ui.trayItem = nil // No system tray available.
	ui.ClickAt(native.Point{X: 318, Y: 34})
	if !ui.quitting || !ui.stopping {
		t.Fatal("close skipped session cleanup")
	}
}

func TestNetworkMode(t *testing.T) {
	ui, session, events := fakeWindow(t)
	if ui.face.Peek().mode != systemProxyMode {
		t.Fatal(ui.face.Peek().mode)
	}

	ui.click("网络模式")
	ui.click(manualMode)
	if ui.preferredNetworkMode() != controller.ModeManual {
		t.Fatal("manual mode not saved")
	}
	ui.click("网络模式")
	ui.click(systemProxyMode)
	if ui.face.Peek().mode != systemProxyMode || ui.preferredNetworkMode() != controller.ModeSystemProxy {
		t.Fatal("mode not saved")
	}
	ui.click("设置")
	ui.click("网络模式")
	if ui.preferredNetworkMode() != controller.ModeSystemProxy {
		t.Fatal("missing selected mode")
	}
	ui.trayToggle()
	if session.State().Mode != controller.ModeSystemProxy || ui.page.Peek() != "" {
		t.Fatal("tray did not use saved mode or dismiss panel")
	}
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeSystemProxy})
	waitFor(t, events, func() bool { return ui.face.Peek().status == "已连接" })
	ui.click("网络模式")
	if b, ok := ui.AccessNamed(systemProxyMode); !ok || !b.Disabled {
		t.Fatal("active mode editable")
	}
	ui.closeSettings()
	session.publish(controller.Snapshot{Status: controller.Disconnected, Err: systemproxy.ErrUnavailable})
	waitFor(t, events, func() bool { return ui.face.Peek().action == "Connect" })
	if ui.face.Peek().mode != systemProxyMode || !strings.Contains(ui.issue, "Manual proxy in Settings") {
		t.Fatal("system proxy failure did not preserve the selected mode and explain how to change it")
	}
}

func TestDesktopTUNMode(t *testing.T) {
	if !platform.Supported {
		t.Skip("desktop TUN is available on Linux")
	}
	ui, session, events := fakeWindow(t)

	ui.click("网络模式")
	ui.click(tunMode)
	ui.power()
	if session.State().Mode != controller.ModeTUN {
		t.Fatal("Connect did not receive the saved TUN mode")
	}
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeTUN})
	waitFor(t, events, func() bool { return ui.face.Peek().status == "已连接" && ui.face.Peek().mode == tunMode })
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
	if !ui.face.Peek().disabled || !ui.trayItem.Disabled {
		t.Fatal("connection actions were enabled during recovery")
	}
	for i := 0; i < 3; i++ {
		ui.toggle()
		ui.trayToggle()
	}
	if starts, stops := session.calls(); starts != 0 || stops != 0 || session.State().Status != controller.Disconnected {
		t.Fatal("connection started before recovery completed")
	}
	close(finish)
	waitFor(t, events, func() bool { return !ui.face.Peek().disabled })
	if !strings.Contains(ui.issue, "Check your desktop proxy settings") ||
		strings.Contains(ui.issue+strings.Join(ui.logs, "\n"), "private proxy settings") {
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
	waitFor(t, events, func() bool { return strings.Contains(ui.issue, "Local proxy is available") })
	if ui.face.Peek().status != "已连接" || ui.face.Peek().mode != manualMode || !strings.Contains(ui.face.Peek().detail, "系统代理设置失败") ||
		strings.Contains(ui.issue+strings.Join(ui.logs, "\n"), "private proxy settings") {
		t.Fatalf("unexpected fallback UI: %s %s %s %s", ui.face.Peek().status, ui.face.Peek().mode, ui.face.Peek().detail, ui.issue)
	}
	warning := ui.issue
	fallback.Health.DNSFailed = true
	session.publish(fallback)
	waitFor(t, events, func() bool { return strings.Contains(ui.issue, "VPN DNS") })
	fallback.Health.DNSFailed = false
	session.publish(fallback)
	waitFor(t, events, func() bool { return ui.issue == warning })
	ui.click("网络模式")
	if b, ok := ui.AccessNamed(manualMode); !ok || !b.Disabled {
		t.Fatal("manual mode not locked")
	}
	ui.closeSettings()
	ui.click(ui.face.Peek().detail + "  ›")

	for _, want := range []string{controller.DefaultHTTPAddr, controller.DefaultSOCKSAddr, "已切换到手动代理"} {
		if !ui.HasText(want) {
			t.Fatal(ui.Texts())
		}
	}
	session.publish(controller.Snapshot{Status: controller.Disconnected, Mode: controller.ModeSystemProxy})
	waitFor(t, events, func() bool { return ui.issue == "" })
	if ui.page.Peek() != "" {
		t.Fatal("stale read-only settings remained open after disconnect")
	}
}

func TestQuitReportsProxyRestoreFailure(t *testing.T) {
	ui, session, events := fakeWindow(t)
	session.stopErr = systemproxy.ErrConflict
	ui.power()
	ui.quit()
	select {
	case <-session.stopStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("controller did not receive Stop")
	}
	session.stopRelease <- struct{}{}
	waitFor(t, events, func() bool { return !ui.stopping })
	if ui.exited || ui.quitting || !strings.Contains(ui.issue, "Check your desktop proxy settings") {
		t.Fatal("quit hid the proxy restore failure")
	}
}

func TestCloseDefaultsToTray(t *testing.T) {
	ui, session, events := fakeWindow(t)

	ui.power()
	session.publish(controller.Snapshot{Status: controller.Connected})
	waitFor(t, events, func() bool { return ui.trayItem.Label == "Disconnect" })
	ui.closeWindow()
	if !ui.hidden || ui.quitting || ui.stopping || session.State().Status != controller.Connected {
		t.Fatal("closing with tray stopped the session")
	}
}

func TestQRDialog(t *testing.T) {
	ui, session, events := fakeWindow(t)
	ui.power()
	ctx, cancel := context.WithCancel(ui.ctx)
	defer cancel()
	dismiss, err := ui.showQR(ctx, image.NewGray(image.Rect(0, 0, 200, 200)))
	if err != nil {
		t.Fatal(err)
	}

	waitFor(t, events, func() bool { return ui.qr.Peek() != nil })
	ui.Frame()
	if !ui.HasText("等待扫码或手机确认…") {
		t.Fatal(ui.Texts())
	}
	ui.click("取消登录")
	select {
	case <-session.stopStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("QR cancel did not stop the controller")
	}
	cancel()
	dismiss()
	session.stopRelease <- struct{}{}
	waitFor(t, events, func() bool { return ui.qr.Peek() == nil && ui.face.Peek().action == "Connect" })
}

type testDesktop struct {
	*sessionWindow
	*native.Tester
	t                         *testing.T
	tray                      *mygo.Menu
	hidden, minimized, exited bool
}

func (d *testDesktop) click(label string) {
	d.t.Helper()
	d.Frame()
	if err := d.Click(label); err != nil {
		d.t.Fatalf("%v: %v", err, d.Texts())
	}
	d.Frame()
	d.Advance(240 * time.Millisecond)
}
func (d *testDesktop) power()      { d.click(d.face.Peek().action) }
func (d *testDesktop) trayToggle() { d.trayItem.Click(d.trayItem, nil) }

type fakeSession struct {
	tunnelServerName string
	mu               sync.Mutex
	current          controller.Snapshot
	changed          chan struct{}
	ctx              context.Context
	stopStarted      chan struct{}
	stopRelease      chan struct{}
	stopErr          error
	starts, stops    int
}

func (session *fakeSession) calls() (int, int) {
	session.mu.Lock()
	defer session.mu.Unlock()
	return session.starts, session.stops
}

func (session *fakeSession) Start(_ context.Context, options controller.Options) error {
	session.mu.Lock()
	session.starts++
	session.mu.Unlock()
	session.tunnelServerName = options.TunnelServerName
	session.publish(controller.Snapshot{Status: controller.Connecting, Mode: options.Mode})
	return nil
}

func (session *fakeSession) Stop(_ context.Context) error {
	session.mu.Lock()
	session.stops++
	session.mu.Unlock()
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

func fakeWindow(t *testing.T) (*testDesktop, *fakeSession, <-chan func()) {
	t.Helper()
	session := &fakeSession{
		ctx: t.Context(), changed: make(chan struct{}), stopStarted: make(chan struct{}), stopRelease: make(chan struct{}),
	}
	ui, events := testWindow(t, session)
	return ui, session, events
}

func testWindow(t *testing.T, session sessionController) (*testDesktop, <-chan func()) {
	t.Helper()
	ctx := t.Context()
	events := make(chan func(), 32)
	ui := newSessionWindow(ctx, session, func(event func()) {
		select {
		case events <- event:
		case <-ctx.Done():
		}
	})
	ui.prefs = preferences{path: filepath.Join(t.TempDir(), "desktop.json"), Login: "browser", Appearance: "system"}
	d := &testDesktop{sessionWindow: ui, t: t}
	ui.show = func() { d.hidden = false }
	ui.hide = func() { d.hidden = true }
	ui.exit = func() { d.exited = true }
	ui.minimize = func() { d.minimized = true }
	ui.applyTheme = func() { ui.dark.Set(ui.prefs.Appearance == "dark") }
	d.tray = ui.trayMenu()
	d.Tester = native.NewTester(ui.view, homeWidth, windowHeight)
	t.Cleanup(d.Tester.Close)
	go ui.watch()
	return d, events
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

func TestSessionEndingWaitsForCleanup(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		d, session, _ := fakeWindow(t)
		session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeSystemProxy})
		d.stopping = stopping
		done := make(chan struct{})
		go func() {
			d.beforeQuit(&mygo.QuitEvent{SessionEnding: true})
			close(done)
		}()
		select {
		case <-session.stopStarted:
		case <-done:
			t.Fatal("session end returned before stopping the controller")
		case <-time.After(3 * time.Second):
			t.Fatal("cleanup did not start")
		}
		select {
		case <-done:
			t.Fatal("session end returned during cleanup")
		case session.stopRelease <- struct{}{}:
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("session end waited for the UI loop")
		}
	}
}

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
	waitFor(t, events, func() bool { return ui.issue != "" })
	if strings.Contains(ui.issue+strings.Join(ui.logs, " "), "192.0.2.") {
		t.Fatal("helper output reached shareable log")
	}
}

func TestBrokenDesktopSettings(t *testing.T) {
	for _, broken := range []string{"", `{"login-mode":"browser","appearance":42}`} {
		current := filepath.Join(t.TempDir(), "desktop.json")
		if err := os.WriteFile(current, []byte(broken), 0600); err != nil {
			t.Fatal(err)
		}
		p, warning := readPreferences(current)
		if warning == nil || p.Login != "qr" || p.Mode != controller.ModeSystemProxy || p.Appearance != "system" {
			t.Fatalf("expected defaults and a warning, got %+v, %v", p, warning)
		}
		if data, err := os.ReadFile(current); err != nil || string(data) != broken {
			t.Fatal("startup changed the invalid settings")
		}
		p.Appearance = "light"
		if err := p.save(); err != nil {
			t.Fatal(err)
		}
		p.Appearance = "dark"
		if err := p.save(); err != nil {
			t.Fatal(err)
		}
		backups, _ := filepath.Glob(current + ".broken-*")
		if len(backups) != 1 {
			t.Fatal("missing backup", backups)
		}
		if data, err := os.ReadFile(backups[0]); err != nil || string(data) != broken {
			t.Fatal("saving lost the original settings")
		}
		if saved, err := readPreferences(current); err != nil || saved.Appearance != "dark" {
			t.Fatal("could not reload repaired settings", err)
		}
	}
}

func TestMissingDesktopSettings(t *testing.T) {
	current := filepath.Join(t.TempDir(), "desktop.json")
	p, err := readPreferences(current)
	if err != nil || p.Login != "qr" || p.Mode != controller.ModeSystemProxy || p.Appearance != "system" {
		t.Fatal("expected defaults", p, err)
	}
	if _, err := os.Stat(current); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("startup should not create settings", err)
	}
}

func TestDesktopLoginPreference(t *testing.T) {
	path := filepath.Join(t.TempDir(), "desktop.json")
	for data, want := range map[string]string{
		`{}`:                       "qr",
		`{"login-mode":"unknown"}`: "qr",
		`{"login-mode":"browser"}`: "browser",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if p, err := readPreferences(path); err != nil || p.Login != want {
			t.Errorf("%s: got %q, %v, want %q", data, p.Login, err, want)
		}
	}
}

func TestConnectedHealthRecovery(t *testing.T) {
	ui, session, events := fakeWindow(t)
	session.publish(controller.Snapshot{Status: controller.Connected, Health: controller.Health{HealthSnapshot: core.HealthSnapshot{UnavailableGroups: 1, DNSFailed: true, GatewayCheckFailed: true}}})
	waitFor(t, events, func() bool { return strings.Contains(ui.issue, "VPN DNS") })
	if !strings.Contains(ui.issue, "gateway identity check failed") || !strings.Contains(ui.issue, "groups (1)") || ui.face.Peek().status != "已连接" {
		t.Fatalf("health lost session state: %s, %s", ui.issue, ui.face.Peek().detail)
	}
	session.publish(controller.Snapshot{Status: controller.Connected, Health: controller.Health{HealthSnapshot: core.HealthSnapshot{Refreshes: 1}}})
	waitFor(t, events, func() bool { return ui.issue == "" })
	logs := strings.Join(ui.logs, " ")
	if !strings.Contains(logs, "Network checks recovered") || !strings.Contains(logs, "Session refreshed") {
		t.Fatal(logs)
	}
}

func TestAppearanceAndLoginPreferences(t *testing.T) {
	ui, _, _ := fakeWindow(t)

	ui.click("设置")
	for _, tc := range []struct{ name, key string }{{"浅色", "light"}, {"深色", "dark"}, {"系统", "system"}} {
		ui.click(tc.name)
		if ui.prefs.Appearance != tc.key || ui.dark.Peek() != (tc.key == "dark") {
			t.Fatal(tc)
		}
	}
	ui.click("登录设置")
	ui.click("企业微信扫码")
	ui.click("浏览器路径")
	path := filepath.Join(t.TempDir(), "browser")
	ui.Type(path)
	ui.click("保存")
	saved, err := readPreferences(ui.prefs.path)
	if err != nil || saved.Login != "qr" || saved.Browser != path {
		t.Fatal(saved, err)
	}
}

func TestProxyClipboardAndFixedStatus(t *testing.T) {
	ui, session, events := fakeWindow(t)
	pos := func() float32 {
		ui.Frame()
		r, ok := ui.Find(ui.face.Peek().status)
		if !ok {
			t.Fatal(ui.Texts())
		}
		return r.Y
	}
	y := pos()
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeManual})
	waitFor(t, events, func() bool { return ui.face.Peek().interactive })
	if pos() != y {
		t.Fatal("connected title moved")
	}
	ui.click("查看代理端口  ›")
	for _, want := range []string{controller.DefaultHTTPAddr, controller.DefaultSOCKSAddr} {
		ui.click("复制")
		if ui.Clipboard() != want || !ui.HasText("已复制") {
			t.Fatal(ui.Clipboard())
		}
	}
	session.publish(controller.Snapshot{Status: controller.Disconnected, Err: context.DeadlineExceeded})
	waitFor(t, events, func() bool { return ui.face.Peek().status == "连接失败" })
	if pos() != y || ui.page.Peek() != "" {
		t.Fatal("stale addresses or displaced title")
	}
	ui.click("连接超时  ›")
	ui.click("重新连接")
	if session.State().Status != controller.Connecting || ui.issue != "" {
		t.Fatal("retry failed")
	}
}

func TestDesktopSheets(t *testing.T) {
	d, session, _ := fakeWindow(t)
	d.click("设置")
	if !d.HasText("未连接") || !d.HasText(systemProxyMode) {
		t.Fatal("missing home backdrop or mode value", d.Texts())
	}
	d.ClickAt(native.Point{X: 176, Y: titleHeight + 164})
	d.Frame()
	if d.page.Peek() != "网络模式" || session.State().Status != controller.Disconnected {
		t.Fatal("sheet did not intercept switch click")
	}
	d.Key(0, native.KeyEscape)
	d.Frame()
	if d.page.Peek() != "设置" {
		t.Fatal("escape skipped settings")
	}
	d.Key(0, native.KeyEscape)
	d.Frame()
	if d.page.Peek() != "" {
		t.Fatal("escape did not dismiss sheet")
	}

	d.click("连接记录")
	rev := strings.Repeat("abcd", 10)
	d.log("Desktop ready, build " + rev)
	d.log("example event")
	d.Frame()
	if !d.HasText("Desktop ready, build "+rev[:8]) || d.HasText(rev) {
		t.Fatal("expected short revision in log panel", d.Texts())
	}
	d.click("复制日志")
	if d.Clipboard() != strings.Join(d.logs, "\n") || !d.HasText("example event") || !d.HasText("已复制") {
		t.Fatal("log display or copy did not update", d.Texts())
	}
	d.ClickAt(native.Point{X: 176, Y: 110})
	d.Frame()
	if d.page.Peek() != "" {
		t.Fatal("backdrop did not dismiss sheet")
	}
}
