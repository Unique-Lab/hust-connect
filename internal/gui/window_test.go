// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"bytes"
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
	"github.com/Unique-Lab/hust-connect/internal/state"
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
		{errors.Join(atrust.ErrInvalidClientData, sensitive), "清除登录信息"},
		{&atrust.SetupError{Stage: atrust.SetupGateway, Err: sensitive}, "网关配置"},
		{&atrust.SetupError{Stage: atrust.SetupSignIn, Err: sensitive}, "校园网登录失败"},
		{&atrust.SetupError{Stage: atrust.SetupResources, Err: sensitive}, "校内资源配置"},
		{&atrust.SetupError{Stage: atrust.SetupTunnel, Err: sensitive}, "分配地址"},
		{&atrust.SetupError{Stage: atrust.SetupTunnel, Err: &atrust.NodeProbeError{}}, "可用的隧道节点"},
		{errors.Join(hustauth.ErrBrowserStart, sensitive), "启动浏览器"},
		{errors.Join(controller.ErrSystemProxyApply, sensitive), "检查系统代理设置"},
		{errors.Join(platform.ErrTUNDNSConflict, sensitive), "DNS 规则冲突"},
		{errors.Join(platform.ErrTUNActive, sensitive), "等待断开"},
		{errors.Join(platform.ErrTUNRouteConflict, sensitive), "手动代理"},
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
		waitForAction("断开中…")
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

	waitForAction("连接")
	ui.power()
	waitForAction("取消连接")
	session.publish(controller.Snapshot{Status: controller.Connecting, Diagnostics: controller.Diagnostics{Stage: "probe"}})
	waitFor(t, events, func() bool { return ui.face.Peek().detail == "正在选择节点" })
	ui.power()
	stop()
	waitForAction("连接")

	ui.power()
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeManual})
	waitForAction("断开连接")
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
	waitForAction("连接")

	ui.power()
	failure := controller.Snapshot{Status: controller.Disconnected, Err: errors.New("private OAuth response")}
	session.publish(failure)
	waitForAction("连接")
	if ui.issue == "" || strings.Contains(ui.issue+strings.Join(ui.logs, "\n"), "private OAuth response") {
		t.Fatal("connection error was missing or displayed raw authentication data")
	}
	ui.power()
	if ui.issue != "" {
		t.Fatal("previous connection error carried to the next attempt")
	}
	session.publish(controller.Snapshot{Status: controller.Connected})
	waitForAction("断开连接")
	session.publish(failure)
	waitForAction("连接")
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
	if ui.HasText("隧道 TLS") || ui.HasText("了解详情") {
		t.Fatal(ui.Texts())
	}
	ui.closeSettings()
	ui.power()
	if got := session.tunnelServerName; got != ui.tunnelServerName {
		t.Fatalf("controller TLS name = %q, want %q", got, ui.tunnelServerName)
	}
}

func TestProxyPortPreferences(t *testing.T) {
	w, session, _ := fakeWindow(t)
	w.click("设置")
	w.click("代理端口")

	// Reject out-of-range port.
	w.click("HTTP 端口")
	w.Key(native.Cmd, native.KeyA)
	w.Type("70000")
	w.click("保存")
	if w.page.Peek() != "代理端口" || !w.HasText("1–65535") {
		t.Fatal("expected range validation error", w.Texts())
	}

	// Reject identical HTTP and SOCKS5 ports.
	w.click("HTTP 端口")
	w.Key(native.Cmd, native.KeyA)
	w.Type("1080")
	w.click("保存")
	if w.page.Peek() != "代理端口" || !w.HasText("不能相同") {
		t.Fatal("expected duplicate port error", w.Texts())
	}

	// Upstream proxy is hidden behind 高级设置 by default.
	if !w.HasText("高级设置 ›") {
		t.Fatal("expected upstream proxy to start collapsed", w.Texts())
	}
	w.click("高级设置")
	if !w.HasText("收起") {
		t.Fatal("expected upstream proxy to expand", w.Texts())
	}

	// Save valid custom ports and upstream proxy.
	w.click("HTTP 端口")
	w.Key(native.Cmd, native.KeyA)
	w.Type("2081")
	w.click("SOCKS5 端口")
	w.Key(native.Cmd, native.KeyA)
	w.Type("2080")
	w.click("上游代理")
	w.Key(native.Cmd, native.KeyA)
	w.Type("http://127.0.0.1:7890")
	w.click("保存")
	if w.page.Peek() != "设置" {
		t.Fatalf("expected return to settings, got %q", w.page.Peek())
	}
	if !w.HasText("2081 / 2080 · 上游") {
		t.Fatalf("expected upstream indicator in settings, got %v", w.Texts())
	}
	saved, err := readPreferences(w.prefs.path)
	if err != nil || saved.httpPort() != 2081 || saved.socksPort() != 2080 || saved.UpstreamProxy != "http://127.0.0.1:7890" {
		t.Fatalf("saved prefs mismatch: %+v, %v", saved, err)
	}
	w.closeSettings()
	w.power()
	if session.httpAddr != "127.0.0.1:2081" || session.socksAddr != "127.0.0.1:2080" || session.upstreamProxy != "http://127.0.0.1:7890" {
		t.Fatalf("controller got http=%q socks=%q upstream=%q", session.httpAddr, session.socksAddr, session.upstreamProxy)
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
	ui.click("登录设置")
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
	waitFor(t, events, func() bool { return ui.face.Peek().action == "连接" })
	if ui.face.Peek().mode != systemProxyMode || !strings.Contains(ui.issue, "改用手动代理") {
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
	if !strings.Contains(ui.issue, "检查系统代理设置") ||
		strings.Contains(ui.issue+strings.Join(ui.logs, "\n"), "private proxy settings") {
		t.Fatal("startup recovery did not report an actionable, sanitized error")
	}
}

func TestWindowSystemProxyFailure(t *testing.T) {
	ui, session, events := fakeWindow(t)
	ui.power()
	for _, cause := range []error{controller.ErrSystemProxyPrepare, controller.ErrSystemProxyApply} {
		session.publish(controller.Snapshot{Status: controller.Disconnected, Mode: controller.ModeSystemProxy, Err: errors.Join(cause, errors.New("private proxy settings"))})
		waitFor(t, events, func() bool { return ui.face.Peek().detail == "系统代理设置失败" })
		f := ui.face.Peek()
		if f.status != "未连接" || f.mode != systemProxyMode || f.travel != 0 || strings.Contains(ui.issue, "Local proxy is available") || strings.Contains(strings.Join(ui.logs, "\n"), "private proxy settings") {
			t.Fatalf("unexpected failure: %+v", f)
		}
		ui.click(f.detail + "  ›")
		ui.click("重新连接")
	}
}

func TestQRRetryPending(t *testing.T) {
	for button, pending := range map[string]string{"重新获取": "正在重新获取…", "用浏览器登录": "正在切换登录方式…"} {
		t.Run(button, func(t *testing.T) {
			ui, session, events := fakeWindow(t)
			ui.power()
			dismiss, err := ui.showQR(ui.ctx, image.NewGray(image.Rect(0, 0, 200, 200)))
			if err != nil {
				t.Fatal(err)
			}
			waitFor(t, events, func() bool { return ui.qr.Peek() != nil })
			ui.click(button)
			for _, name := range []string{"重新获取", "用浏览器登录", "取消登录"} {
				if b, ok := ui.AccessNamed(name); !ok || !b.Disabled {
					t.Fatalf("%s enabled or missing", name)
				}
			}
			dismiss()
			waitFor(t, events, func() bool { return ui.qr.Peek() == nil })
			ui.Frame()
			if !ui.HasText(pending) {
				t.Fatal(ui.Texts())
			}
			select {
			case <-session.stopStarted:
			case <-time.After(3 * time.Second):
				t.Fatal("retry did not stop current session")
			}
			session.stopRelease <- struct{}{}
			waitFor(t, events, func() bool { return !ui.stopping })
			ui.Frame()
			if starts, stops := session.calls(); starts != 2 || stops != 1 || !ui.HasText(pending) {
				t.Fatal(starts, stops, ui.Texts())
			}
			if button == "重新获取" {
				if _, err := ui.showQR(ui.ctx, image.NewGray(image.Rect(0, 0, 200, 200))); err != nil {
					t.Fatal(err)
				}
			} else {
				session.publish(controller.Snapshot{Status: controller.Connecting, Diagnostics: controller.Diagnostics{Stage: "sign-in"}})
			}
			waitFor(t, events, func() bool { return ui.qrPending.Peek() == "" })
			ui.Frame()
			if ui.HasText(pending) {
				t.Fatal(ui.Texts())
			}
		})
	}
}

func TestExpiredQRRetryFailure(t *testing.T) {
	ui, session, events := fakeWindow(t)
	ui.qrExpired.Set(true)
	ui.click("重新获取")
	if !ui.HasText("正在重新获取…") {
		t.Fatal(ui.Texts())
	}
	if b, ok := ui.AccessNamed("用浏览器登录"); !ok || !b.Disabled {
		t.Fatal("login switch enabled during refresh")
	}
	session.publish(controller.Snapshot{Status: controller.Disconnected, Err: context.DeadlineExceeded})
	waitFor(t, events, func() bool { return ui.face.Peek().detail == "连接超时" })
	ui.Frame()
	if ui.HasText("正在重新获取…") || !ui.HasText("连接失败") {
		t.Fatal(ui.Texts())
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
	if ui.exited || ui.quitting || !strings.Contains(ui.issue, "检查系统代理设置") {
		t.Fatal("quit hid the proxy restore failure")
	}
}

func TestCloseDefaultsToTray(t *testing.T) {
	ui, session, events := fakeWindow(t)

	items := ui.tray.Items()
	if len(items) != 4 || items[0].Label != "显示主窗口" || items[1].Label != "连接" || items[3].Label != "退出" {
		t.Fatal(items)
	}
	idle := ui.face.Peek()
	ui.power()
	session.publish(controller.Snapshot{Status: controller.Connected, Mode: controller.ModeSystemProxy})
	waitFor(t, events, func() bool { return ui.trayItem.Label == "断开连接" })
	connected := ui.face.Peek()
	if connected.trayTip() != "HUST Connect · 已连接 · 系统代理" || bytes.Equal(trayIcon(idle.lamp), trayIcon(connected.lamp)) {
		t.Fatal(connected.trayTip())
	}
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
	if !ui.HasText("等待扫描二维码或在手机上确认…") {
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
	waitFor(t, events, func() bool { return ui.qr.Peek() == nil && ui.face.Peek().action == "连接" })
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
	httpAddr         string
	socksAddr        string
	upstreamProxy    string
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
	session.httpAddr = options.HTTPAddr
	session.socksAddr = options.SOCKSAddr
	session.upstreamProxy = options.UpstreamProxy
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
	t.Cleanup(func() {
		if u := d.Untracked(); len(u) > 0 {
			t.Errorf("untracked signal reads: %v", u)
		}
		if ow := d.OwnedWrites(); len(ow) > 0 {
			t.Errorf("signal writes in owned scope: %v", ow)
		}
		if se := d.StaticEffects(); len(se) > 0 {
			t.Errorf("static effects: %v", se)
		}
		d.Tester.Close()
	})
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
	session.publish(controller.Snapshot{Status: controller.Connected, Health: controller.Health{HealthSnapshot: core.HealthSnapshot{DNSFailed: true, GatewayCheckFailed: true}}})
	waitFor(t, events, func() bool { return strings.Contains(ui.issue, "VPN 域名解析") })
	if !strings.Contains(ui.issue, "网关身份验证失败") || ui.face.Peek().status != "已连接" {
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
	ui.click("高级设置")
	path := filepath.Join(t.TempDir(), "chrome.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	ui.chooseBrowser = func() ([]string, error) { return []string{path}, nil }
	ui.click("选择")
	ui.click("保存")
	ui.click("登录设置")
	ui.click("二维码")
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
	d.click("登录设置")
	d.Frame()
	if d.page.Peek() != "登录设置" || session.State().Status != controller.Disconnected {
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

	d.click("连接诊断")
	rev := strings.Repeat("abcd", 10)
	d.log("Desktop ready, build " + rev)
	d.log("example event")
	d.Frame()
	if !d.HasText("健康检查") || !d.HasText("全部正常") || !d.HasText("本地代理") {
		t.Fatal("expected diagnostic summary card", d.Texts())
	}
	if !d.HasText("桌面版已启动，版本 "+rev[:8]) || d.HasText(rev) {
		t.Fatal("expected short revision in log panel", d.Texts())
	}
	d.click("复制")
	if !strings.Contains(d.Clipboard(), strings.Join(d.logs, "\n")) || !strings.Contains(d.Clipboard(), "健康检查") || !d.HasText("example event") || !d.HasText("已复制") {
		t.Fatal("diagnostic copy or display did not update", d.Clipboard(), d.Texts())
	}
	d.click("清除")
	if len(d.logs) != 0 || !d.HasText("暂无事件记录") {
		t.Fatal(d.Texts())
	}
	d.log("new event")
	d.Frame()
	if !d.HasText("new event") || d.HasText("example event") {
		t.Fatal(d.Texts())
	}
	d.ClickAt(native.Point{X: 176, Y: 58})
	d.Frame()
	if d.page.Peek() != "" {
		t.Fatal("backdrop did not dismiss sheet")
	}
}

func TestLoginOptionsAndClearConfirmation(t *testing.T) {
	w, session, _ := fakeWindow(t)
	root := t.TempDir()
	for _, key := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME"} {
		t.Setenv(key, root)
	}
	path, err := state.DefaultPath()
	if err != nil || !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		t.Fatal("non-test session path")
	}
	if err := state.Save(path, []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	w.click("设置")
	w.click("登录设置")
	w.click("二维码")
	if _, ok := w.AccessNamed("浏览器路径"); ok {
		t.Fatal("browser controls in QR mode")
	}
	w.click("保存")
	w.click("清除登录信息")
	w.click("取消")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	w.click("清除登录信息")
	w.click("清除")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || !w.HasText("已清除登录信息") {
		t.Fatal(err, w.Texts())
	}
	if w.prefs.Login != "qr" {
		t.Fatal("lost unsaved change")
	}
	session.publish(controller.Snapshot{Status: controller.Connected})
	w.render()
	w.click("设置")
	if b, ok := w.AccessNamed("清除登录信息"); !ok || !b.Disabled || !w.HasText("请先断开") {
		t.Fatal(w.Texts())
	}
}

func TestBrowserValidationAndSaveFailure(t *testing.T) {
	w, _, _ := fakeWindow(t)
	w.click("设置")
	w.click("登录设置")
	w.click("高级设置")
	w.click("浏览器路径")
	w.Type("bad")
	w.click("保存")
	if !w.HasText("请选择可运行的浏览器程序") {
		t.Fatal(w.Texts())
	}
	w.click("二维码")
	w.prefs.path = ""
	w.click("保存")
	if w.page.Peek() != "登录设置" || !w.HasText("无法保存设置") {
		t.Fatal(w.Texts())
	}
}

func TestPowerDrag(t *testing.T) {
	w, s, _ := fakeWindow(t)
	w.Frame()
	left := native.Point{X: 139, Y: titleHeight + 164}
	right := native.Point{X: 225, Y: left.Y}
	w.Drag(left, native.Point{X: left.X + 24, Y: left.Y})
	w.Advance(220 * time.Millisecond)
	if starts, _ := s.calls(); starts != 0 {
		t.Fatal("short drag connected")
	}
	w.Drag(left, right)
	w.Advance(220 * time.Millisecond)
	if starts, stops := s.calls(); starts != 1 || stops != 0 {
		t.Fatalf("drag started %d stopped %d", starts, stops)
	}
	s.publish(controller.Snapshot{Status: controller.Connected})
	w.render()
	w.Frame()
	w.Drag(right, left)
	if !w.stopping {
		t.Fatal("drag did not disconnect")
	}
}

func TestTrayNotifications(t *testing.T) {
	w, s, _ := fakeWindow(t)
	var messages []string
	w.background = func() bool { return w.hidden }
	w.notify = func(message string) { messages = append(messages, message) }
	w.closeWindow()
	w.show()
	w.closeWindow()
	if len(messages) != 1 {
		t.Fatal(messages)
	}
	publish := func(status controller.Status, err error) {
		s.publish(controller.Snapshot{Status: status, Err: err})
		w.render()
		w.render()
	}
	publish(controller.Connecting, nil)
	publish(controller.Disconnected, context.DeadlineExceeded)
	publish(controller.Connected, nil)
	publish(controller.Disconnected, nil)
	if len(messages) != 3 || !strings.Contains(messages[1], "连接失败") || !strings.Contains(messages[2], "意外断开") {
		t.Fatal(messages)
	}
	publish(controller.Connected, nil)
	publish(controller.Disconnecting, nil)
	publish(controller.Disconnected, nil)
	w.show()
	publish(controller.Connecting, nil)
	publish(controller.Disconnected, context.DeadlineExceeded)
	if len(messages) != 3 {
		t.Fatal(messages)
	}
}

func TestLoginSheetFitsContent(t *testing.T) {
	w, _, _ := fakeWindow(t)
	w.click("设置")
	w.click("登录设置")
	heading := func() float32 {
		t.Helper()
		r, ok := w.Find("返回设置")
		if !ok {
			t.Fatal(w.Texts())
		}
		return r.Y
	}
	collapsed := heading()
	w.click("高级设置")
	if heading() >= collapsed {
		t.Fatal("browser options did not expand the sheet")
	}
	w.Resize(305, 192)
	w.Frame()
	y := heading()
	w.Scroll(native.Point{X: 148, Y: 155}, 0, 220)
	w.Frame()
	if r, ok := w.Find("保存"); !ok || r.Y < y || r.Y+r.H > 192 || heading() != y {
		t.Fatal("save out of reach", r)
	}
}

func TestUnsupportedBrowserShowsError(t *testing.T) {
	w, _, _ := fakeWindow(t)
	w.click("设置")
	w.click("登录设置")
	w.click("高级设置")
	for _, name := range []string{"firefox.exe", "Safari.exe", "unknown-browser.exe"} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte("fixture"), 0700); err != nil {
			t.Fatal(err)
		}
		w.chooseBrowser = func() ([]string, error) { return []string{path}, nil }
		w.click("选择")
		w.click("保存")
		if w.page.Peek() != "登录设置" || !w.HasText("不支持此浏览器") || !w.HasText("Edge") {
			t.Fatal(w.Texts())
		}
	}
}

func TestFriendlyOS(t *testing.T) {
	cases := map[string]string{
		"linux":   "Linux",
		"windows": "Windows",
		"darwin":  "macOS",
		"freebsd": "freebsd",
	}
	for in, want := range cases {
		if got := friendlyOS(in); got != want {
			t.Errorf("friendlyOS(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShouldTick(t *testing.T) {
	manualConnected := controller.Snapshot{Status: controller.Connected, Mode: controller.ModeManual, EffectiveMode: controller.ModeManual}
	sysConnected := controller.Snapshot{Status: controller.Connected, Mode: controller.ModeSystemProxy, EffectiveMode: controller.ModeSystemProxy}
	disconnected := controller.Snapshot{Status: controller.Disconnected, Mode: controller.ModeSystemProxy}
	if shouldTick(manualConnected, "") {
		t.Fatal("manual connected outside diagnostics should not tick")
	}
	if !shouldTick(manualConnected, "连接诊断") {
		t.Fatal("manual connected with diagnostics open must tick")
	}
	if !shouldTick(sysConnected, "") {
		t.Fatal("system-proxy connected must tick")
	}
	if shouldTick(disconnected, "连接诊断") {
		t.Fatal("disconnected should not tick")
	}
}

func TestManualWarningTitleAndBackdropBack(t *testing.T) {
	w, session, events := fakeWindow(t)

	// Sub-page backdrop click returns to 设置, matching Escape.
	w.click("设置")
	w.click("登录设置")
	w.Frame()
	if w.page.Peek() != "登录设置" {
		t.Fatalf("expected 登录设置, got %q", w.page.Peek())
	}
	w.ClickAt(native.Point{X: 176, Y: 58})
	w.Frame()
	if w.page.Peek() != "设置" {
		t.Fatalf("expected backdrop click on sub-page to return to 设置, got %q", w.page.Peek())
	}
	w.ClickAt(native.Point{X: 176, Y: 58})
	w.Frame()
	if w.page.Peek() != "" {
		t.Fatalf("expected backdrop click on 设置 to close sheet, got %q", w.page.Peek())
	}

	// Manual mode + health warning shows 连接警告 title instead of 手动代理.
	session.publish(controller.Snapshot{
		Status:        controller.Connected,
		Mode:          controller.ModeManual,
		EffectiveMode: controller.ModeManual,
		Health:        controller.Health{DNSFailed: true},
	})
	waitFor(t, events, func() bool { return w.face.Peek().detail == "查看连接警告" })
	w.click("查看连接警告  ›")
	w.Frame()
	if !w.HasText("连接警告") {
		t.Fatalf("expected 连接警告 sheet title, got %v", w.Texts())
	}
}

func TestTrayIconAntiAliased(t *testing.T) {
	data := trayIcon(0x95e161)
	img, err := native.DecodeImage(data)
	if err != nil {
		t.Fatalf("decode trayIcon: %v", err)
	}
	if img == nil {
		t.Fatal("decoded trayIcon is nil")
	}
}
