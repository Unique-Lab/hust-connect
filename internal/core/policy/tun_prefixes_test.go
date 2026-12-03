// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestTUNPrefixes(t *testing.T) {
	index := NewIPIndex([]IPResource{
		{IPMin: net.ParseIP("192.0.2.6"), IPMax: net.ParseIP("192.0.2.10"), Protocol: "tcp"},
		{IPMin: net.ParseIP("192.0.2.4"), IPMax: net.ParseIP("192.0.2.7"), Protocol: "udp"},
		{IPMin: net.ParseIP("192.0.2.11"), IPMax: net.ParseIP("192.0.2.11"), Protocol: "icmp"},
		{IPMin: net.ParseIP("255.255.255.255"), IPMax: net.ParseIP("255.255.255.255"), Protocol: "all"},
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
