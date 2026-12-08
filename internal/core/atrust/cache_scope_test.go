// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"encoding/json"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func TestGatewayCacheScope(t *testing.T) {
	const gateway = "campus.test:443"
	cookie := auth.Cookie{Host: "CAMPUS.test", Scheme: "https", Name: "sid"}
	foreign := auth.Cookie{Host: "campus.test:8443", Scheme: "https", Name: "sid"}
	data := auth.ClientAuthData{Gateway: gateway, DeviceID: "device", ServerVersionInfo: json.RawMessage(`{"code":0}`), Cookies: []auth.Cookie{cookie, foreign}}
	same := scopeClientAuthData(data, "Campus.test.")
	if same.Gateway != gateway || same.DeviceID == "" || len(same.ServerVersionInfo) == 0 || len(same.Cookies) != 1 || same.Cookies[0] != cookie {
		t.Fatalf("same gateway: %+v", same)
	}
	other := scopeClientAuthData(data, "campus.test:8443")
	if other.Gateway != "campus.test:8443" || other.DeviceID != "" || len(other.ServerVersionInfo) != 0 || len(other.Cookies) != 0 {
		t.Fatalf("other gateway: %+v", other)
	}
	data.Gateway = ""
	legacy := scopeClientAuthData(data, gateway)
	if legacy.Gateway != gateway || legacy.DeviceID == "" || len(legacy.ServerVersionInfo) != 0 || len(legacy.Cookies) != 1 {
		t.Fatalf("legacy gateway: %+v", legacy)
	}
	data.Cookies = nil
	if got := scopeClientAuthData(data, gateway); len(got.ServerVersionInfo) != 0 || got.DeviceID != "" {
		t.Fatalf("unscoped record was used: %+v", got)
	}
	for _, value := range []string{"[2001:DB8::1]", "[2001:db8::1]:443", "2001:db8::1"} {
		if got := gatewayCacheKey(value); got != "[2001:db8::1]:443" {
			t.Errorf("key %q = %q", value, got)
		}
	}
}
