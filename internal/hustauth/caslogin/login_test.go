// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package caslogin

import (
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"strings"
	"testing"
)

func TestSelectDomain(t *testing.T) {
	const cas = "https://pass.hust.edu.cn/cas/login"
	option := func(domain, login string) auth.AuthInfo {
		return auth.AuthInfo{AuthType: "auth/httpsOauth2", LoginDomain: domain, LoginURL: login}
	}
	preferred := option(DefaultDomain, cas)
	alternate := option("other", cas)
	foreign := option("foreign", "https://pass.hust.edu.cn.example.org/cas/login")
	password := auth.AuthInfo{AuthType: "auth/psw", LoginDomain: "password"}

	for _, tt := range []struct {
		name      string
		available []auth.AuthInfo
		explicit  string
		want      auth.AuthInfo
		wantError string
	}{
		{name: "default", available: []auth.AuthInfo{alternate, preferred}, want: preferred},
		{name: "explicit", available: []auth.AuthInfo{alternate, preferred}, explicit: "other", want: alternate},
		{name: "fallback", available: []auth.AuthInfo{foreign, alternate, password}, want: alternate},
		{name: "no fallback for explicit", available: []auth.AuthInfo{alternate, foreign, password}, explicit: "missing", wantError: `"foreign", "other"`},
		{name: "ambiguous fallback", available: []auth.AuthInfo{alternate, option("second", cas)}, wantError: `"other", "second"`},
		{name: "duplicate fallback domain", available: []auth.AuthInfo{alternate, option("other", foreign.LoginURL)}, wantError: `"other"`},
		{name: "duplicate fallback domain with another candidate", available: []auth.AuthInfo{alternate, option("other", foreign.LoginURL), option("second", cas)}, wantError: `"other", "second"`},
		{name: "duplicate explicit", available: []auth.AuthInfo{preferred, option("other", cas), option("other", foreign.LoginURL)}, explicit: "other", wantError: `"customOAuth39725", "other"`},
		{name: "duplicate default", available: []auth.AuthInfo{preferred, preferred, alternate}, wantError: `"customOAuth39725", "other"`},
		{name: "no school candidate", available: []auth.AuthInfo{foreign, password}, wantError: `"foreign"`},
		{name: "no OAuth2 method", available: []auth.AuthInfo{password}, wantError: "no OAuth2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectDomain(tt.available, tt.explicit)
			if tt.wantError != "" {
				if got != (auth.AuthInfo{}) || err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("selectDomain = %+v, %v, want error containing %q", got, err, tt.wantError)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("selectDomain = %+v, %v, want %+v", got, err, tt.want)
			}
		})
	}
}
