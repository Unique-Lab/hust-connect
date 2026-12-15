// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package authchallenge

import (
	"errors"
	"net/url"
	"strings"
)

// MatchesOAuth2Callback checks the HTTPS origin and exact path for the current gateway.
func MatchesOAuth2Callback(raw, expected string) bool {
	callback, err := url.Parse(raw)
	if err != nil || callback.Scheme != "https" || callback.Hostname() == "" ||
		callback.User != nil || callback.Fragment != "" {
		return false
	}
	want, err := url.Parse(expected)
	if err != nil || want.Scheme != "https" || want.User != nil ||
		want.Fragment != "" || want.EscapedPath() == "" ||
		!strings.EqualFold(callback.Hostname(), want.Hostname()) ||
		callback.EscapedPath() != want.EscapedPath() {
		return false
	}

	port, wantPort := callback.Port(), want.Port()
	if port == "" {
		port = "443"
	}
	if wantPort == "" {
		wantPort = "443"
	}
	return port == wantPort
}

func ValidateOAuth2Callback(raw, expected string) error {
	if !MatchesOAuth2Callback(raw, expected) {
		return errors.New("invalid OAuth2 callback URL for the current gateway")
	}
	callback, _ := url.Parse(raw)
	query, err := url.ParseQuery(callback.RawQuery)
	if query.Has("error") {
		return errors.New("the school declined OAuth2 authorization; restart login")
	}
	if codes := query["code"]; err != nil || len(codes) != 1 || codes[0] == "" {
		return errors.New("OAuth2 callback did not contain one authorization code; restart login")
	}
	return nil
}
