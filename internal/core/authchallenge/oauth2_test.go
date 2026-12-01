// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package authchallenge

import "testing"

func TestMatchesOAuth2Callback(t *testing.T) {
	const expected = "https://vpn.example.com/passport/v1/auth/httpsOauth2"
	for _, test := range []struct {
		callback string
		want     bool
	}{
		{expected + "?state=mock&code=mock", true},
		{"https://VPN.example.com:443/passport/v1/auth/httpsOauth2?code=mock", true},
		{"https://vpn.example.com:8443/passport/v1/auth/httpsOauth2?code=mock", false},
		{"http://vpn.example.com/passport/v1/auth/httpsOauth2?code=mock", false},
		{"https://vpn.example.com.evil.test/passport/v1/auth/httpsOauth2?code=mock", false},
		{"https://vpn.example.com@evil.test/passport/v1/auth/httpsOauth2?code=mock", false},
		{"https://vpn.example.com/passport/v1/auth/%68ttpsOauth2?code=mock", false},
		{expected + "/other?code=mock", false},
		{expected + "?code=mock#fragment", false},
	} {
		if got := MatchesOAuth2Callback(test.callback, expected); got != test.want {
			t.Errorf("MatchesOAuth2Callback(%q) = %t, want %t", test.callback, got, test.want)
		}
	}
}
