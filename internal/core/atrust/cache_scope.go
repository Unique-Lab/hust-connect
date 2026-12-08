// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func gatewayCacheKey(endpoint string) string {
	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		host, portText = endpoint, "443"
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")); err == nil {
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

func scopeClientAuthData(data auth.ClientAuthData, endpoint string) auth.ClientAuthData {
	key := gatewayCacheKey(endpoint)
	empty := auth.ClientAuthData{Gateway: key}
	if key == "" || data.Gateway != "" && gatewayCacheKey(data.Gateway) != key {
		return empty
	}
	var cookies []auth.Cookie
	for _, cookie := range data.Cookies {
		if strings.EqualFold(cookie.Scheme, "https") && gatewayCacheKey(cookie.Host) == key {
			cookies = append(cookies, cookie)
		}
	}
	if data.Gateway == "" {
		if len(cookies) == 0 {
			return empty
		}
		// Old records identify each cookie's origin but not the origin of
		// the cached manifest. Retain eligible cookies, not that manifest.
		data.ServerVersionInfo = nil
	}
	data.Gateway, data.Cookies = key, cookies
	return data
}
