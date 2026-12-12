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
	index := buildIPIndex(IPIndex{
		testIPRange(netip.MustParseAddr("192.0.2.6"), netip.MustParseAddr("192.0.2.10"), policyRule{Protocol: "tcp"}),
		testIPRange(netip.MustParseAddr("192.0.2.4"), netip.MustParseAddr("192.0.2.7"), policyRule{Protocol: "udp"}),
		testIPRange(netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.11"), policyRule{Protocol: "icmp"}),
		testIPRange(netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("255.255.255.255"), policyRule{Protocol: "all"}),
	})
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.4/30"),
		netip.MustParsePrefix("192.0.2.8/31"),
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	if prefixes := index.TUNPrefixes(); !slices.Equal(prefixes, want) {
		t.Fatalf("prefixes = %v, want %v", prefixes, want)
	}
}
