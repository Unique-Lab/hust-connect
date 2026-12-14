// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type fakeBackend struct {
	values map[string]value
	writes []string
	ignore string
}

func (*fakeBackend) ID() string { return "fake" }
func (b *fakeBackend) Read(_ context.Context, key string) (value, error) {
	return b.values[key], nil
}
func (b *fakeBackend) Write(ctx context.Context, entry change, _ bool) error {
	if err := verify(ctx, b, entry.Key, entry.Before); err != nil {
		return err
	}
	key, v := entry.Key, entry.After
	b.writes = append(b.writes, key)
	if key != b.ignore {
		b.values[key] = v
	}
	return nil
}
func (*fakeBackend) Notify(context.Context) error { return nil }
func (*fakeBackend) Plan(host, port string) []change {
	return []change{set("host", host+":"+port), set("mode", "manual")}
}

type switchedBackend struct {
	*fakeBackend
	previous backend
}

func (switchedBackend) ID() string { return "switched" }

func (b switchedBackend) recoveryBackend(string) backend { return b.previous }

func TestSystemProxyRecoversOriginalBackendAfterSwitch(t *testing.T) {
	previous := &fakeBackend{values: map[string]value{"mode": {true, "auto"}}}
	current := switchedBackend{fakeBackend: &fakeBackend{values: make(map[string]value)}, previous: previous}
	path := filepath.Join(t.TempDir(), "proxy.json")
	first := &Transaction{unlock: func() {}, backend: previous, path: path}
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	if err := first.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	restarted := &Transaction{unlock: func() {}, backend: current, path: path}
	if err := restarted.Rollback(); err != nil {
		t.Fatal(err)
	}
	if previous.values["host"].Present || previous.values["mode"].Text != "auto" || len(current.writes) != 0 {
		t.Fatal("recovery must restore the original backend and leave the current one alone")
	}
	if err := restarted.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	if !current.values["host"].Present || previous.values["host"].Present {
		t.Fatal("new transaction must use the current backend")
	}
}

func TestBrokenProxyJournalIsPreserved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "system-proxy.json")
	if err := os.WriteFile(path, []byte("broken journal"), 0600); err != nil {
		t.Fatal(err)
	}
	b := &fakeBackend{}
	txn := &Transaction{path: path, backend: b, unlock: func() {}}
	if err := txn.Rollback(); !errors.Is(err, ErrConflict) {
		t.Fatalf("unexpected recovery result: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "broken journal" || len(b.writes) != 0 {
		t.Fatal("recovery changed a broken journal or proxy settings", err)
	}
}

func TestInterruptedSystemProxyRecovery(t *testing.T) {
	b := &fakeBackend{values: map[string]value{"mode": {true, "auto"}}}
	path := filepath.Join(t.TempDir(), "proxy.json")
	first := &Transaction{unlock: func() {}, backend: b, path: path}
	if err := first.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
		t.Fatal(err)
	}
	if got := b.values["host"]; got != (value{true, "127.0.0.1:1081"}) {
		t.Fatalf("proxy host was not set: %+v", got)
	}
	restarted := &Transaction{unlock: func() {}, backend: b, path: path}
	if err := restarted.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := b.values["host"]; got.Present {
		t.Fatalf("proxy host was not unset: %+v", got)
	}
	if got := b.values["mode"].Text; got != "auto" {
		t.Fatalf("restored proxy mode is %q", got)
	}
	if !reflect.DeepEqual(b.writes, []string{"host", "mode", "mode", "host"}) {
		t.Fatalf("proxy writes in wrong order: %v", b.writes)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery file still present: %v", err)
	}
}

func TestSystemProxyFailureRollsBackPartialWrite(t *testing.T) {
	b := &fakeBackend{values: make(map[string]value), ignore: "mode"}
	var unlocked bool
	txn := &Transaction{backend: b, path: filepath.Join(t.TempDir(), "proxy.json"), unlock: func() { unlocked = true }}
	if err := txn.Apply(t.Context(), netip.MustParseAddrPort("[::1]:1081")); err == nil {
		t.Fatal("apply accepted a write that was silently dropped")
	}
	if err := txn.Close(); err != nil {
		t.Fatal(err)
	}
	if b.values["host"].Present || !unlocked {
		t.Fatal("partial apply was not cleaned up")
	}
}

func TestLiveProxyCheckNeverReclaimsExternalSettings(t *testing.T) {
	b := &fakeBackend{values: make(map[string]value)}
	path := filepath.Join(t.TempDir(), "proxy.json")
	txn := &Transaction{unlock: func() {}, backend: b, path: path}
	if err := txn.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
		t.Fatal(err)
	}
	if err := txn.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.values["host"] = value{true, "other-proxy:8888"}
	if err := txn.Check(t.Context()); !errors.Is(err, ErrConflict) || len(b.writes) != 2 {
		t.Fatalf("external change: %v writes %v", err, b.writes)
	}
	if err := txn.Rollback(); !errors.Is(err, ErrConflict) {
		t.Fatalf("restore returned %v, want ownership conflict", err)
	}
	if len(b.writes) != 2 || b.values["host"].Text != "other-proxy:8888" {
		t.Fatal("restore overwrote externally modified settings")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("journal should remain available: %v", err)
	}
}
