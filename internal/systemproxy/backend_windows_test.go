// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWindowsProxyPolicyChecksOnlyActiveRestrictions(t *testing.T) {
	type policyKey struct {
		root       registry.Key
		path, name string
	}
	unrelated := policyKey{registry.LOCAL_MACHINE, internetSettingsPolicy, "CallLegacyWCMPolicies"}
	perUser := policyKey{registry.LOCAL_MACHINE, internetSettingsPolicy, "ProxySettingsPerUser"}
	userProxy := policyKey{registry.CURRENT_USER, internetControlPolicy, "Proxy"}
	machineProxy := policyKey{registry.LOCAL_MACHINE, internetControlPolicy, "Proxy"}
	userAuto := policyKey{registry.CURRENT_USER, internetControlPolicy, "Autoconfig"}
	machineAuto := policyKey{registry.LOCAL_MACHINE, internetControlPolicy, "Autoconfig"}
	for _, test := range []struct {
		name    string
		values  map[policyKey]uint64
		blocked string
	}{
		{"unrelated policy", map[policyKey]uint64{unrelated: 1}, ""},
		{"restrictions disabled", map[policyKey]uint64{perUser: 1, userProxy: 0, machineProxy: 0, userAuto: 0, machineAuto: 0}, ""},
		{"machine-wide proxy", map[policyKey]uint64{perUser: 0}, perUser.name},
		{"user proxy locked", map[policyKey]uint64{userProxy: 1}, userProxy.name},
		{"machine proxy locked", map[policyKey]uint64{machineProxy: 1}, machineProxy.name},
		{"user auto configuration locked", map[policyKey]uint64{userAuto: 1}, userAuto.name},
		{"machine auto configuration locked", map[policyKey]uint64{machineAuto: 1}, machineAuto.name},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkWindowsProxyPolicies(func(root registry.Key, path, name string) (uint64, error) {
				if name == unrelated.name {
					t.Fatal("queried an unrelated policy")
				}
				value, exists := test.values[policyKey{root, path, name}]
				if !exists {
					return 0, registry.ErrNotExist
				}
				return value, nil
			})
			if test.blocked == "" {
				if err != nil {
					t.Fatalf("expected proxy changes to be allowed, got %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.blocked) {
				t.Fatalf("expected a restriction for %s, got %v", test.blocked, err)
			}
		})
	}
}

func TestWindowsProxyScopeAndLock(t *testing.T) {
	first, err := proxyPath()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", t.TempDir())
	second, err := proxyPath()
	if err != nil || first != second {
		t.Fatalf("unexpected proxy scope: %v", err)
	}
	// Exercise LockFileEx and the production WinINet transaction without writing LAN settings.
	path := filepath.Join(t.TempDir(), "proxy.json")
	b := &rasWinINET{}
	b.values = map[string]value{windowsKey: snapshotWinINET(winOptions{Flags: 1})}
	owner, err := claim(t.Context(), path, windowsBackend{b}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := os.Stat(filepath.Join(os.Getenv("LOCALAPPDATA"), "hust-connect")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created an extra lock in the session directory")
	}
	if other, err := claim(t.Context(), path, windowsBackend{b}, false); !errors.Is(err, ErrActive) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("second claim: %v", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := claim(t.Context(), path, windowsBackend{b}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
}
