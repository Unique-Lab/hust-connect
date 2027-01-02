// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
)

func normalizeEndpoint(endpoint, defaultPort string) string {
	endpoint = strings.TrimSpace(endpoint)
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		host, portText = endpoint, defaultPort
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); err == nil {
		host = ip.String()
	} else if host == "" || strings.ContainsAny(host, "/?#@\\[]: \r\n\t") {
		return ""
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return ""
	}
	return net.JoinHostPort(host, strconv.FormatUint(port, 10))
}

func gatewayCacheKey(endpoint string) string { return normalizeEndpoint(endpoint, "443") }

func normalizeNodeAddress(address string) (string, bool) {
	got := normalizeEndpoint(address, "441")
	return got, got != ""
}

func scopeClientAuthData(data auth.ClientAuthData, endpoint string) auth.ClientAuthData {
	key := gatewayCacheKey(endpoint)
	empty := auth.ClientAuthData{Gateway: key}
	if key == "" || gatewayCacheKey(data.Gateway) != key {
		return empty
	}
	var cookies []auth.Cookie
	for _, cookie := range data.Cookies {
		if strings.EqualFold(cookie.Scheme, "https") && gatewayCacheKey(cookie.Host) == key {
			cookies = append(cookies, cookie)
		}
	}
	data.Gateway, data.Cookies = key, cookies
	return data
}
