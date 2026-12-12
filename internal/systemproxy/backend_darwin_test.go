//go:build cgo

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDarwinProxyPlan(t *testing.T) {
	b := &darwinProxy{service: "test-service"}
	plan := b.Plan("::1", "1080")
	if len(plan) != 1 || plan[0].Key != darwinKey || !plan[0].After.Present {
		t.Fatal("macOS proxy changes should be written as one setting")
	}
	want := map[string]string{
		"HTTPEnable": "1", "HTTPProxy": "::1", "HTTPPort": "1080",
		"HTTPSEnable": "1", "HTTPSProxy": "::1", "HTTPSPort": "1080",
		"SOCKSEnable": "0", "ProxyAutoConfigEnable": "0", "ProxyAutoDiscoveryEnable": "0",
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(plan[0].After.Text), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("macOS proxy plan = %v, err = %v, want %v", got, err, want)
	}
}

func TestDarwinProxyRejectsUnknownJournalField(t *testing.T) {
	b := &darwinProxy{service: "test-service"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tampered := value{Present: true, Text: `{"HTTPProxyPassword":"unexpected"}`}
	if err := b.Write(ctx, change{Key: darwinKey, After: tampered}, false); err == nil || errors.Is(err, context.Canceled) {
		t.Fatal("journal field should be rejected before opening preferences")
	}
}

func TestDarwinProxySelectsRecoveryService(t *testing.T) {
	unbound, err := platformBackend()
	if err != nil {
		t.Fatal(err)
	}
	current := unbound.(*darwinProxy)
	if current.ID() != "" {
		t.Fatal("backend selected a service before recovery")
	}
	if saved := current.recoveryBackend("macos:wifi"); saved == nil || saved.ID() != "macos:wifi" {
		t.Fatal("recovery must work without a primary service")
	}
	current.service = "ethernet"
	recovery := current.recoveryBackend("macos:wifi")
	if recovery == nil || recovery.ID() != "macos:wifi" || current.ID() != "macos:ethernet" {
		t.Fatal("recovery must target the journal service without changing the current one")
	}
	for _, id := range []string{"kde:wifi", "macos:", "macos:wifi\x00extra"} {
		if current.recoveryBackend(id) != nil {
			t.Errorf("accepted invalid macOS backend ID %q", id)
		}
	}
}

func TestDarwinCanceledWriteNeverOpensPreferences(t *testing.T) {
	b := &darwinProxy{service: "test-service"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	plan := b.Plan("127.0.0.1", "1081")[0]
	if err := b.Write(ctx, plan, true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := b.Notify(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestDarwinPrimaryChangeKeepsRecoveryTarget(t *testing.T) {
	b := &darwinProxy{service: "wifi", primary: func() (string, error) { return "ethernet", nil }}
	txn := &Transaction{unlock: func() {}, backend: b, expected: b.Plan("127.0.0.1", "1081")}
	if err := txn.Check(t.Context()); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed primary: %v", err)
	}
	if err := txn.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081")); !errors.Is(err, ErrConflict) || b.ID() != "macos:wifi" {
		t.Fatalf("changed primary accepted: %v", err)
	}
}

func TestDarwinMachineClaimSurvivesPendingRecovery(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "claim")
	journal := filepath.Join(dir, "proxy.json")
	txn := &Transaction{path: journal, unlock: func() {}}
	if err := claimMachineAt(txn, marker); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journal, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	txn.unlock()
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("lost claim before recovery", err)
	}
	// The same user can finish recovery under their stable per-user lock.
	next := &Transaction{path: journal, unlock: func() {}}
	if err := claimMachineAt(next, marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	next.unlock()
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("claim after recovery: %v", err)
	}
	if err := os.Symlink(dir, marker); err != nil {
		t.Fatal(err)
	}
	if err := claimMachineAt(next, marker); !errors.Is(err, ErrActive) {
		t.Fatalf("accepted foreign marker: %v", err)
	}
}
