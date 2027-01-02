// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"net/netip"
	"slices"
	"testing"
)

func TestTUNPrefixes(t *testing.T) {
	policy := mustCompilePolicy(t, policyResponse(t, `{"id":"vpn","accessModel":"L3VPN","addressList":[
{"host":"192.0.2.6-192.0.2.10","protocol":"tcp","port":"80"},
{"host":"192.0.2.4-192.0.2.7","protocol":"udp","port":"53"},
{"host":"192.0.2.11","protocol":"icmp","port":"0"},
{"host":"255.255.255.255","protocol":"all","port":"443"}]}`))
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.4/30"),
		netip.MustParsePrefix("192.0.2.8/31"),
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	if prefixes := policy.ip.TUNPrefixes(); !slices.Equal(prefixes, want) {
		t.Fatalf("prefixes = %v, want %v", prefixes, want)
	}
}
