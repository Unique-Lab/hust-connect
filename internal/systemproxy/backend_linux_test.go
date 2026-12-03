//go:build !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxKDEProxy(t *testing.T) {
	requireLinuxCommands(t, "kreadconfig6", "kwriteconfig6")
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_CONFIG_DIRS", dir)
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("KDE_SESSION_VERSION", "6")
	binDir := t.TempDir()
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	signalLog := filepath.Join(dir, "signals")
	t.Setenv("TEST_PROXY_SIGNAL_LOG", signalLog)
	if err := os.WriteFile(filepath.Join(binDir, "gdbus"),
		[]byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$TEST_PROXY_SIGNAL_LOG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	b, err := platformBackend()
	if err != nil {
		t.Fatal(err)
	}
	if b.ID() != "kde:"+filepath.Join(dir, "kioslaverc") {
		t.Fatalf("backend = %q", b.ID())
	}
	checkLinuxPlan(t, b, "::1")
	if err := b.Notify(context.Background()); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(signalLog)
	if err != nil {
		t.Fatal(err)
	}
	want := "emit\n--session\n--object-path\n/KIO/Scheduler\n--signal\norg.kde.KIO.Scheduler.reparseSlaveConfiguration\n''\n"
	if string(args) != want {
		t.Fatalf("signal arguments = %q, want %q", args, want)
	}
	t.Run("restore after editing bypass list", func(t *testing.T) {
		txn := &Transaction{backend: b, path: filepath.Join(dir, "proxy.json"), unlock: func() {}}
		if err := txn.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
			t.Fatal(err)
		}
		exceptions := value{true, "localhost,127.0.0.0/8,::1,intranet.test"}
		if err := b.Write(t.Context(), "NoProxyFor", exceptions); err != nil {
			t.Fatal(err)
		}
		if err := txn.Close(); err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string]value{"NoProxyFor": exceptions, "httpProxy": {}, "httpsProxy": {}, "ProxyType": {}} {
			if got, err := b.Read(t.Context(), key); err != nil || got != want {
				t.Errorf("%s after disconnect = %+v, %v, want %+v", key, got, err, want)
			}
		}
		if _, err := os.Stat(txn.path); !os.IsNotExist(err) {
			t.Fatalf("recovery journal was not removed: %v", err)
		}
	})
	verifyLinuxCredentialGuard(t, b, "httpProxy", "http://user:secret@host:8080")
}

func TestLinuxGNOMEProxy(t *testing.T) {
	requireLinuxCommands(t, "gsettings")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("GSETTINGS_BACKEND", "keyfile")
	t.Setenv("XDG_CURRENT_DESKTOP", "GNOME")
	schema, err := exec.Command("gsettings", "get", "org.gnome.system.proxy", "mode").Output()
	if err != nil || string(schema) != "'none'\n" {
		t.Skip("GNOME proxy schemas or keyfile backend unavailable")
	}
	if _, err := exec.LookPath("gjs"); err != nil {
		requireLinuxCommands(t, "python3")
		if err := exec.Command("python3", "-c", "from gi.repository import Gio").Run(); err != nil {
			t.Skip("PyGObject unavailable")
		}
	}
	b, err := platformBackend()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.ID(), "gnome:") {
		t.Fatalf("backend = %q", b.ID())
	}
	checkLinuxPlan(t, b, "::1")
	verifyLinuxCredentialGuard(t, b, "http/host", "'http://user:secret@host:8080'")
}

func requireLinuxCommands(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s unavailable", name)
		}
	}
}

func checkLinuxPlan(t *testing.T, b backend, host string) {
	t.Helper()
	ctx := context.Background()
	for _, setting := range b.Plan(host, "18421") {
		before, err := b.Read(ctx, setting.Key)
		if err != nil || before.Present {
			t.Fatalf("read unset %s: %+v, %v", setting.Key, before, err)
		}
		if err := b.Write(ctx, setting.Key, setting.Value); err != nil {
			t.Fatalf("apply %s: %v", setting.Key, err)
		}
		applied, err := b.Read(ctx, setting.Key)
		if err != nil || applied != setting.Value {
			t.Fatalf("read applied %s: %+v, %v, want %+v", setting.Key, applied, err, setting.Value)
		}
		if err := b.Write(ctx, setting.Key, before); err != nil {
			t.Fatalf("restore %s: %v", setting.Key, err)
		}
		restored, err := b.Read(ctx, setting.Key)
		if err != nil || restored != before {
			t.Fatalf("read restored %s: %+v, %v, want %+v", setting.Key, restored, err, before)
		}
	}
}

func verifyLinuxCredentialGuard(t *testing.T, b backend, key, credential string) {
	t.Helper()
	ctx := context.Background()
	if err := b.Write(ctx, key, value{Present: true, Text: credential}); err != nil {
		t.Fatal(err)
	}
	got, err := b.Read(ctx, key)
	if err == nil || strings.Contains(err.Error(), "secret") || got != (value{}) {
		t.Fatal("backend exposed a credential-bearing proxy value")
	}
}
