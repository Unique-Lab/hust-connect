//go:build cgo

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestDarwinProxyPlan(t *testing.T) {
	b := &darwinProxy{service: "test-service"}
	plan := b.Plan("::1", "1080")
	if len(plan) != 1 || plan[0].Key != darwinKey || !plan[0].Value.Present {
		t.Fatal("macOS proxy changes should be written as one setting")
	}
	want := map[string]string{
		"HTTPEnable": "1", "HTTPProxy": "::1", "HTTPPort": "1080",
		"HTTPSEnable": "1", "HTTPSProxy": "::1", "HTTPSPort": "1080",
		"SOCKSEnable": "0", "ProxyAutoConfigEnable": "0", "ProxyAutoDiscoveryEnable": "0",
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(plan[0].Value.Text), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("macOS proxy plan = %v, err = %v, want %v", got, err, want)
	}
}

func TestDarwinProxyRejectsUnknownJournalField(t *testing.T) {
	b := &darwinProxy{service: "test-service"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tampered := value{Present: true, Text: `{"HTTPProxyPassword":"unexpected"}`}
	if err := b.CompareAndSwap(ctx, darwinKey, value{}, tampered); err == nil || errors.Is(err, context.Canceled) {
		t.Fatal("journal field should be rejected before opening preferences")
	}
}

func TestDarwinProxySelectsRecoveryService(t *testing.T) {
	current := &darwinProxy{service: "ethernet"}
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
