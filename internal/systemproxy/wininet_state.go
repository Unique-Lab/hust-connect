// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type winOptions struct {
	Flags   uint32 `json:"flags"`
	Server  string `json:"server"`
	Bypass  string `json:"bypass"`
	AutoURL string `json:"auto_url"`
}

const (
	winProxyEnabled = 2
	winProxyAuto    = 4 | 8 // PAC script and auto-detect
)

// winINETSuperseded is deliberately conservative. It proves that an enabled
// known proxy no longer uses our endpoint without changing anything. PAC,
// unknown syntax and still-enabled mixed ownership are not safe to retire.
func winINETSuperseded(current, after value) bool {
	var now, installed winOptions
	if !current.Present || !after.Present || json.Unmarshal([]byte(current.Text), &now) != nil ||
		json.Unmarshal([]byte(after.Text), &installed) != nil || now.AutoURL != "" || now.Flags&winProxyAuto != 0 || now.Flags & ^uint32(15) != 0 {
		return false
	}
	var endpoints []netip.AddrPort
	for _, part := range strings.Split(installed.Server, ";") {
		endpoint, err := netip.ParseAddrPort(proxyAddress(part))
		if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
			return false
		}
		endpoints = append(endpoints, endpoint)
	}
	if now.Flags&winProxyEnabled == 0 {
		return true
	}
	for _, part := range strings.Split(now.Server, ";") {
		address := proxyAddress(part)
		got, err := netip.ParseAddrPort(address)
		if err != nil {
			host, portText, splitErr := net.SplitHostPort(address)
			port, portErr := strconv.ParseUint(portText, 10, 16)
			if splitErr != nil || portErr != nil || port == 0 || !strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
				return false // An opaque host could still resolve to loopback.
			}
			for _, endpoint := range endpoints {
				if endpoint.Port() == uint16(port) {
					return false
				}
			}
			continue
		}
		if got.Port() == 0 || got.Addr().Zone() != "" {
			return false
		}
		for _, endpoint := range endpoints {
			if got.Port() == endpoint.Port() && got.Addr().Unmap() == endpoint.Addr().Unmap() {
				return false
			}
		}
	}
	return true
}

func proxyAddress(part string) string {
	if _, address, ok := strings.Cut(part, "="); ok {
		part = address
	}
	return strings.TrimSpace(part)
}

func validateWinINETSnapshot(current, desired value) error {
	var state winOptions
	if !current.Present || json.Unmarshal([]byte(current.Text), &state) != nil {
		return ErrConflict
	}
	// Do not take over a working external proxy when retrying with a prior
	// HUST Connect preference. The local proxy remains usable independently.
	if state.Flags&winProxyEnabled != 0 && current != desired {
		return ErrConflict
	}
	return nil
}
