//go:build !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/state"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

func TestWindowRechecksRecoveryOnButtonAndTray(t *testing.T) {
	config := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", config)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CURRENT_DESKTOP", "unsupported")
	session := new(controller.Controller)
	ui, events := testWindow(t, session)
	ui.recoverSystemProxy(systemproxy.RecoverOnStartup)
	waitFor(t, events, func() bool { return !ui.recovering })
	// Fail safely at state load even if a regression skips preflight.
	path, err := state.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(config, "hust-connect", "system-proxy.json")
	for _, start := range []func(){ui.power, ui.trayToggle} {
		if err := state.Save(journal, []byte("bad journal")); err != nil {
			t.Fatal(err)
		}
		start()
		waitFor(t, events, func() bool {
			return session.State().Status == controller.Disconnected && strings.Contains(ui.issue, "恢复原系统代理")
		})
		if !errors.Is(session.State().Err, systemproxy.ErrRecoveryBlocked) {
			t.Fatal(session.State().Err)
		}
		if err := os.Remove(journal); err != nil {
			t.Fatal(err)
		}
		start()
		waitFor(t, events, func() bool {
			return session.State().Status == controller.Disconnected && ui.face.Peek().detail == "系统代理设置失败"
		})
		if !errors.Is(session.State().Err, controller.ErrSystemProxyPrepare) || ui.face.Peek().status != "未连接" {
			t.Fatal(session.State().Err, ui.face.Peek())
		}
	}
}
