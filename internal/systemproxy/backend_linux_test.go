//go:build !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"errors"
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
	checkLinuxBypassEdit(t, b, "NoProxyFor", "localhost,127.0.0.0/8,::1,intranet.test")
	verifyLinuxCredentialGuard(t, b, "httpProxy", "http://user:secret@host:8080")
}

func isolateGNOME(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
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
}

func TestLinuxGNOMEProxy(t *testing.T) {
	isolateGNOME(t)
	b, err := platformBackend()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.ID(), "gnome:") {
		t.Fatalf("backend = %q", b.ID())
	}
	checkLinuxBypassEdit(t, b, "ignore-hosts", "['localhost', '127.0.0.0/8', '::1', 'intranet.test']")
	for _, key := range []string{"http/host", "https/host", "http/port", "https/port", "mode"} {
		if b.(gnomeProxy).preserveExternalChange(key) {
			t.Errorf("unexpected exception to ownership check for %s", key)
		}
	}
	verifyLinuxCredentialGuard(t, b, "http/host", "'http://user:secret@host:8080'")
}

func checkLinuxBypassEdit(t *testing.T, b backend, key, list string) {
	t.Run("restore after editing bypass list", func(t *testing.T) {
		txn := &Transaction{backend: b, path: filepath.Join(t.TempDir(), "proxy.json"), unlock: func() {}}
		if err := txn.Apply(t.Context(), netip.MustParseAddrPort("[::1]:1081")); err != nil {
			t.Fatal(err)
		}
		if err := txn.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		exceptions := value{true, list}
		old, err := b.Read(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Write(t.Context(), change{Key: key, Before: old, After: exceptions}, false); err != nil {
			t.Fatal(err)
		}
		if err := txn.Close(); err != nil {
			t.Fatal(err)
		}
		for _, entry := range b.Plan("::1", "1081") {
			var want value
			if entry.Key == key {
				want = exceptions
			}
			if err := verify(t.Context(), b, entry.Key, want); err != nil {
				t.Error(err)
			}
		}
		if _, err := os.Stat(txn.path); !os.IsNotExist(err) {
			t.Fatalf("recovery journal was not removed: %v", err)
		}
	})
}

func requireLinuxCommands(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s unavailable", name)
		}
	}
}

func verifyLinuxCredentialGuard(t *testing.T, b backend, key, credential string) {
	t.Helper()
	ctx := context.Background()
	if err := b.Write(ctx, set(key, credential), false); err != nil {
		t.Fatal(err)
	}
	got, err := b.Read(ctx, key)
	if err == nil || strings.Contains(err.Error(), "secret") || got != (value{}) {
		t.Fatal("backend exposed a credential-bearing proxy value")
	}
}

func TestGNOMESharedConfiguration(t *testing.T) {
	isolateGNOME(t)
	ctx := t.Context()
	a, err := Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if _, err := Prepare(ctx); !errors.Is(err, ErrActive) {
		t.Fatalf("second prepare before apply = %v", err)
	}
	if err := a.Apply(ctx, netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(ctx); !errors.Is(err, ErrActive) {
		t.Fatalf("second prepare after apply = %v", err)
	}
	if err := RecoverOnStartup(ctx); !errors.Is(err, ErrActive) {
		t.Fatalf("recovery while active = %v", err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	second := netip.MustParseAddrPort("127.0.0.1:2081")
	if err := b.Apply(ctx, second); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, second); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed transaction applied: %v", err)
	}
	if port, err := b.backend.Read(ctx, "http/port"); err != nil || port.Text != "2081" {
		t.Fatalf("late cleanup changed port: %+v, %v", port, err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"mode", "http/port", "https/port"} {
		if got, err := b.backend.Read(ctx, key); err != nil || got.Present {
			t.Errorf("%s remained set: %+v, %v", key, got, err)
		}
	}
}

func TestGNOMEInterruptedAcrossDesktops(t *testing.T) {
	isolateGNOME(t)
	requireLinuxCommands(t, "kreadconfig6", "kwriteconfig6", "gdbus")
	ctx := t.Context()
	a, err := Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
		a.unlock()
		t.Fatal(err)
	}
	a.unlock() // simulate process exit without restoring settings
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("KDE_SESSION_VERSION", "6")
	exceptions := value{true, "['example.test']"}
	old, err := a.backend.Read(ctx, "ignore-hosts")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.backend.Write(ctx, change{Key: "ignore-hosts", Before: old, After: exceptions}, false); err != nil {
		t.Fatal(err)
	}
	if err := Recover(ctx); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]value{"mode": {}, "http/port": {}, "https/port": {}, "ignore-hosts": exceptions} {
		if got, err := a.backend.Read(ctx, key); err != nil || got != want {
			t.Errorf("%s = %+v, %v, want %+v", key, got, err, want)
		}
	}
}

func TestLegacyProxyScope(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	ctx := t.Context()
	paths, err := proxyPaths()
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{values: make(map[string]value)}
	old := Transaction{unlock: func() {}, backend: b, path: paths.legacy}
	if err := old.Apply(ctx, netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
		t.Fatal(err)
	}
	release, err := lock(paths.legacy + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	_, err = paths.claim(ctx, b, false)
	release()
	if !errors.Is(err, ErrActive) {
		t.Fatalf("active legacy owner = %v", err)
	}
	foreign := switchedBackend{fakeBackend: b}
	if _, err := paths.claim(ctx, foreign, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("foreign legacy journal = %v", err)
	}
	if err := os.WriteFile(paths.current, []byte("ambiguous"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := paths.claim(ctx, b, false); !errors.Is(err, ErrConflict) || len(b.writes) != 2 {
		t.Fatalf("ambiguous recovery order = %v, %v", err, b.writes)
	}
	if err := os.Remove(paths.current); err != nil {
		t.Fatal(err)
	}
	b.values["host"] = value{true, "external.test:443"}
	if _, err := paths.claim(ctx, b, false); !errors.Is(err, ErrConflict) || len(b.writes) != 2 {
		t.Fatalf("external proxy overwritten: %v %v", err, b.writes)
	}
	b.values["host"] = value{true, "127.0.0.1:1081"}
	txn, err := paths.claim(ctx, b, false)
	if err != nil {
		t.Fatal(err)
	}
	defer txn.Close()
	if b.values["host"].Present || journalPossible(paths.legacy) || txn.path != paths.current {
		t.Fatal("legacy recovery did not switch to shared journal")
	}
}

func TestClaimLocksEmptyLegacyScope(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	paths, err := proxyPaths()
	if err != nil {
		t.Fatal(err)
	}
	txn, err := paths.claim(t.Context(), &fakeBackend{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer txn.Close()
	if err := os.MkdirAll(filepath.Dir(paths.legacy), 0700); err != nil {
		t.Fatal(err)
	}
	unlock, err := lock(paths.legacy + ".lock")
	if err == nil {
		unlock()
	}
	if !errors.Is(err, ErrActive) {
		t.Fatalf("legacy client could claim proxy: %v", err)
	}
}
