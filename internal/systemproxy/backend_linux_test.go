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

func TestClaimUsesOnlyProxyConfigDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	sessionDir := filepath.Join(t.TempDir(), "session")
	t.Setenv("XDG_STATE_HOME", sessionDir)
	path, err := proxyPath()
	if err != nil {
		t.Fatal(err)
	}
	txn, err := claim(t.Context(), path, &fakeBackend{}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer txn.Close()
	if _, err := os.Stat(sessionDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("proxy claim touched the session directory", err)
	}
}

type fakeKDEBackend struct {
	kdeProxy
	values map[string]value
	writes []string
}

func (b *fakeKDEBackend) Read(_ context.Context, key string) (value, error) {
	return b.values[key], nil
}

func (b *fakeKDEBackend) Write(ctx context.Context, entry change, _ bool) error {
	if err := verify(ctx, b, entry.Key, entry.Before); err != nil {
		return err
	}
	b.writes = append(b.writes, entry.Key)
	b.values[entry.Key] = entry.After
	return nil
}

func (*fakeKDEBackend) Notify(context.Context) error { return nil }

func TestLinuxKDESupersededJournalRecovery(t *testing.T) {
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	t.Run("clash turned on then off", func(t *testing.T) {
		b := &fakeKDEBackend{kdeProxy: kdeProxy{file: "/tmp/kioslaverc"}, values: map[string]value{}}
		path := filepath.Join(t.TempDir(), "system-proxy.json")
		txn := &Transaction{backend: b, path: path, unlock: func() {}}
		if err := txn.Apply(t.Context(), endpoint); err != nil {
			t.Fatal(err)
		}
		writesBefore := len(b.writes)
		// Clash sets its own endpoint and later disables system proxy.
		b.values["httpProxy"] = value{true, "http://127.0.0.1:7890"}
		b.values["httpsProxy"] = value{true, "http://127.0.0.1:7890"}
		b.values["ProxyType"] = value{true, "0"}
		if err := txn.Rollback(); err != nil {
			t.Fatalf("expected stale journal to retire cleanly, got %v", err)
		}
		if len(b.writes) != writesBefore || b.values["httpProxy"].Text != "http://127.0.0.1:7890" {
			t.Fatalf("recovery overwrote external proxy settings: writes=%v values=%+v", b.writes[writesBefore:], b.values)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale journal was not removed: %v", err)
		}
		if err := txn.Apply(t.Context(), endpoint); err != nil {
			t.Fatalf("reconnect after external toggle failed: %v", err)
		}
	})

	t.Run("clash still active", func(t *testing.T) {
		b := &fakeKDEBackend{kdeProxy: kdeProxy{file: "/tmp/kioslaverc"}, values: map[string]value{}}
		path := filepath.Join(t.TempDir(), "system-proxy.json")
		txn := &Transaction{backend: b, path: path, unlock: func() {}}
		if err := txn.Apply(t.Context(), endpoint); err != nil {
			t.Fatal(err)
		}
		writesBefore := len(b.writes)
		b.values["httpProxy"] = value{true, "http://127.0.0.1:7890"}
		b.values["httpsProxy"] = value{true, "http://127.0.0.1:7890"}
		if err := txn.Rollback(); err != nil {
			t.Fatalf("expected superseded journal to retire cleanly, got %v", err)
		}
		if len(b.writes) != writesBefore {
			t.Fatalf("recovery overwrote active Clash settings: %v", b.writes[writesBefore:])
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale journal was not removed: %v", err)
		}
	})

	t.Run("partial ownership still conflicts", func(t *testing.T) {
		b := &fakeKDEBackend{kdeProxy: kdeProxy{file: "/tmp/kioslaverc"}, values: map[string]value{}}
		path := filepath.Join(t.TempDir(), "system-proxy.json")
		txn := &Transaction{backend: b, path: path, unlock: func() {}}
		if err := txn.Apply(t.Context(), endpoint); err != nil {
			t.Fatal(err)
		}
		b.values["httpsProxy"] = value{true, "http://127.0.0.1:7890"}
		if err := txn.Rollback(); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected conflict on partial ownership, got %v", err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("journal should be preserved on partial ownership: %v", err)
		}
	})
}

func TestLinuxGNOMEGroupSuperseded(t *testing.T) {
	var b gnomeProxy
	plan := b.Plan("127.0.0.1", "1081")
	after := map[string]value{}
	for _, entry := range plan {
		after[entry.Key] = entry.After
	}
	// Disabled mode -> superseded.
	off := mapsCopy(after)
	off["mode"] = value{true, "'none'"}
	if !b.groupSuperseded(plan, off) {
		t.Fatal("disabled GNOME proxy should be superseded")
	}
	// Both endpoints replaced -> superseded.
	clash := mapsCopy(after)
	clash["http/port"] = value{true, "7890"}
	clash["https/port"] = value{true, "7890"}
	if !b.groupSuperseded(plan, clash) {
		t.Fatal("fully replaced GNOME proxy should be superseded")
	}
	// Partial ownership -> NOT superseded.
	partial := mapsCopy(after)
	partial["https/port"] = value{true, "7890"}
	if b.groupSuperseded(plan, partial) {
		t.Fatal("partially owned GNOME proxy must not be superseded")
	}
}

func mapsCopy(src map[string]value) map[string]value {
	dst := make(map[string]value, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
