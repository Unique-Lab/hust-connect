// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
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
