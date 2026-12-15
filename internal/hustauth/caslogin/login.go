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
	return func(available []auth.AuthInfo) (auth.AuthInfo, error) {
		return selectDomain(available, domain)
	}
}

func selectDomain(available []auth.AuthInfo, explicit string) (auth.AuthInfo, error) {
	wanted := explicit
	if wanted == "" {
		wanted = DefaultDomain
	}
	selected := make(map[string]*auth.AuthInfo)
	casURLs := 0
	casDomain := ""
	for i := range available {
		candidate := &available[i]
		if candidate.AuthType != "auth/httpsOauth2" || candidate.LoginDomain == "" {
			continue
		}
		if _, ok := selected[candidate.LoginDomain]; ok {
			selected[candidate.LoginDomain] = nil
		} else {
			selected[candidate.LoginDomain] = candidate
		}
		login, err := url.Parse(candidate.LoginURL)
		if err == nil && IsCAS(login) && login.EscapedPath() == "/cas/login" {
			casURLs++
			casDomain = candidate.LoginDomain
		}
	}
	if info := selected[wanted]; info != nil {
		return *info, nil
	}
	// Even a single CAS login is ambiguous if another method shares its domain.
	if _, ok := selected[wanted]; explicit == "" && !ok && casURLs == 1 {
		if info := selected[casDomain]; info != nil {
			return *info, nil
		}
	}
	if len(selected) == 0 {
		return auth.AuthInfo{}, errors.New("gateway advertised no OAuth2 authentication domains")
	}
	domains := slices.Sorted(maps.Keys(selected))
	for i, domain := range domains {
		domains[i] = fmt.Sprintf("%q", domain)
	}
	return auth.AuthInfo{}, fmt.Errorf("OAuth2 domain %q did not select one HUST login; choose --auth-domain from %s", wanted, strings.Join(domains, ", "))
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
