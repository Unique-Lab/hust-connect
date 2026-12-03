// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package caslogin selects the HUST CAS login method across platforms.
package caslogin

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
)

const DefaultDomain = "customOAuth39725"

func LoginMethod(domain string) auth.LoginMethod {
	return auth.HTTPSOauth2Login{
		SelectDomain: func(available []auth.AuthInfo) (string, error) {
			return selectDomain(available, domain)
		},
	}
}

func selectDomain(available []auth.AuthInfo, explicit string) (string, error) {
	wanted := explicit
	if wanted == "" {
		wanted = DefaultDomain
	}
	var candidates, fallback []string
	exact := 0
	for _, candidate := range available {
		if candidate.AuthType != "auth/httpsOauth2" || candidate.LoginDomain == "" {
			continue
		}
		candidates = append(candidates, candidate.LoginDomain)
		if candidate.LoginDomain == wanted {
			exact++
		}
		login, err := url.Parse(candidate.LoginURL)
		if err == nil && IsCAS(login) && login.EscapedPath() == "/cas/login" {
			fallback = append(fallback, candidate.LoginDomain)
		}
	}
	if exact == 1 {
		return wanted, nil
	}
	if explicit == "" && exact == 0 && len(fallback) == 1 {
		// A duplicate domain would make an explicit override ambiguous too.
		matches := 0
		for _, domain := range candidates {
			if domain == fallback[0] {
				matches++
			}
		}
		if matches == 1 {
			return fallback[0], nil
		}
	}
	if len(candidates) == 0 {
		return "", errors.New("gateway advertised no OAuth2 authentication domains")
	}
	slices.Sort(candidates)
	domains := make([]string, 0, len(candidates))
	for _, candidate := range slices.Compact(candidates) {
		domains = append(domains, fmt.Sprintf("%q", candidate))
	}
	return "", fmt.Errorf("OAuth2 domain %q did not select one HUST login; choose --auth-domain from %s", wanted, strings.Join(domains, ", "))
}

func IsCAS(u *url.URL) bool {
	return u.Scheme == "https" && strings.EqualFold(u.Hostname(), "pass.hust.edu.cn") &&
		(u.Port() == "" || u.Port() == "443") && u.User == nil &&
		strings.HasPrefix(u.EscapedPath(), "/cas/")
}

// IsCASNavigation reports whether raw can be opened in the HUST login WebView.
func IsCASNavigation(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && IsCAS(u)
}
