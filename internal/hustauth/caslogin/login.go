// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package caslogin selects the HUST CAS login method across platforms.
package caslogin

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

const DefaultDomain = "customOAuth39725"

func LoginMethod(domain string) auth.LoginMethod {
	return func(available []auth.AuthInfo) (string, error) {
		return selectDomain(available, domain)
	}
}

func selectDomain(available []auth.AuthInfo, explicit string) (string, error) {
	wanted := explicit
	if wanted == "" {
		wanted = DefaultDomain
	}
	counts := make(map[string]int)
	var fallback []string
	for _, candidate := range available {
		if candidate.AuthType != "auth/httpsOauth2" || candidate.LoginDomain == "" {
			continue
		}
		counts[candidate.LoginDomain]++
		login, err := url.Parse(candidate.LoginURL)
		if err == nil && IsCAS(login) && login.EscapedPath() == "/cas/login" {
			fallback = append(fallback, candidate.LoginDomain)
		}
	}
	if counts[wanted] == 1 {
		return wanted, nil
	}
	// Even a single CAS login is ambiguous if another method shares its domain.
	if explicit == "" && counts[wanted] == 0 && len(fallback) == 1 && counts[fallback[0]] == 1 {
		return fallback[0], nil
	}
	if len(counts) == 0 {
		return "", errors.New("gateway advertised no OAuth2 authentication domains")
	}
	domains := slices.Sorted(maps.Keys(counts))
	for i, domain := range domains {
		domains[i] = fmt.Sprintf("%q", domain)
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
