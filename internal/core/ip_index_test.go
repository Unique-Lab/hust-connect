// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func testIPv4(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }

func testIPRange(lo, hi netip.Addr, r policyRule) indexedResource {
	return indexedResource{policyRule: r, start: binary.BigEndian.Uint32(lo.AsSlice()), end: binary.BigEndian.Uint32(hi.AsSlice())}
}

func TestIndexPreservesFirstMatchingResource(t *testing.T) {
	index := buildIPIndex(IPIndex{
		testIPRange(netip.MustParseAddr("10.0.0.0"), netip.MustParseAddr("10.0.0.255"), policyRule{PortMin: 1, PortMax: 65535, Protocol: "all", AppID: "first"}),
		testIPRange(netip.MustParseAddr("10.0.0.42"), netip.MustParseAddr("10.0.0.42"), policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "more-specific"}),
	})
	resource, ok := index.MatchTunnel(netip.MustParseAddr("10.0.0.42"), "tcp", 443)
	if !ok {
		t.Fatal("overlapping resource did not match")
	}
	if resource.AppID != "first" {
		t.Fatalf("matched AppID = %q, want first rule", resource.AppID)
	}
}

func TestTunnelCandidateReportUsesSelectionRank(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.8")
	index := buildIPIndex(IPIndex{
		testIPRange(ip, ip, policyRule{AppID: "l3", PortMin: 443, PortMax: 443, Protocol: "all", EnableTCPPrefL3: true}),
		testIPRange(ip, ip, policyRule{AppID: "port-mismatch", PortMin: 80, PortMax: 80, Protocol: "tcp"}),
		testIPRange(ip, netip.MustParseAddr("192.0.2.16"), policyRule{AppID: "first-tcp", PortMin: 443, PortMax: 443, Protocol: "tcp"}),
		testIPRange(ip, ip, policyRule{AppID: "udp", PortMin: 443, PortMax: 443, Protocol: "udp"}),
		testIPRange(netip.MustParseAddr("192.0.2.0"), ip, policyRule{AppID: "last-tcp", PortMin: 443, PortMax: 443, Protocol: "tcp"}),
		testIPRange(netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.16"), policyRule{AppID: "outside", PortMin: 443, PortMax: 443, Protocol: "tcp"}),
	})
	winner, found := index.MatchTunnel(ip, "tcp", 443)
	if !found || winner.AppID != "first-tcp" {
		t.Fatalf("got %q, want first TCP tunnel rule", winner.AppID)
	}
}

func TestAllRequiresMatchingPort(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	index := buildIPIndex(IPIndex{testIPRange(ip, ip, policyRule{AppID: "ping", Protocol: "all", PortMin: 80, PortMax: 80})})
	if route, ok := index.MatchTunnel(ip, "icmp", -1); ok {
		t.Fatalf("ICMP route = %+v, matched %v", route, ok)
	}
}

func BenchmarkIndexMatch(b *testing.B) {
	for _, resourceCount := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("rules_%d", resourceCount), func(b *testing.B) {
			resources := make(IPIndex, resourceCount)
			for i := range resources {
				ip := testIPv4(10, byte(i>>8), byte(i), 1)
				resources[i] = testIPRange(ip, ip, policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp"})
			}
			index := buildIPIndex(resources)
			target := testIPv4(10, byte((resourceCount-1)>>8), byte(resourceCount-1), 1)
			b.ReportAllocs()
			for b.Loop() {
				if _, ok := index.MatchTunnel(target, "tcp", 443); !ok {
					b.Fatal("target did not match")
				}
			}
		})
	}
}

func TestTunnelIndexMatchesLinearGatewayOrder(t *testing.T) {
	var rules IPIndex
	for i := range 40 {
		lo := byte(i * 7 % 32)
		rules = append(rules, testIPRange(testIPv4(10, 0, 0, lo), testIPv4(10, 0, 0, lo+byte(i%15)), policyRule{PortMin: uint16(80 + i%3), PortMax: uint16(81 + i%3),
			Protocol: []string{"tcp", "udp", "all"}[i%3], EnableTCPPrefL3: i%2 == 0, AppID: fmt.Sprint(i),
		}))
	}
	index := buildIPIndex(slices.Clone(rules))
	for last := range 49 {
		for port := 79; port <= 84; port++ {
			for _, proto := range []string{"tcp", "udp"} {
				ip := testIPv4(10, 0, 0, byte(last))
				want := ""
				for _, rule := range rules {
					if byte(last) < byte(rule.start) || byte(last) > byte(rule.end) ||
						port < int(rule.PortMin) || port > int(rule.PortMax) || (rule.Protocol != "all" && rule.Protocol != proto) {
						continue
					}
					if want == "" {
						want = rule.AppID
					}
					if proto != "tcp" || !rule.EnableTCPPrefL3 {
						want = rule.AppID
						break
					}
				}
				got, ok := index.MatchTunnel(ip, proto, port)
				if (want != "") != ok || got.AppID != want {
					t.Fatalf("%s %s:%d matched %q, want %q", proto, ip, port, got.AppID, want)
				}
			}
		}
	}
}

func TestIndexMatchesFirstCoveringRange(t *testing.T) {
	// Exercise both ends of IPv4, duplicate intervals and a wide rule hidden
	// behind shorter, nested ranges.
	const last = ^uint32(0)
	rules := IPIndex{
		{policyRule: policyRule{AppID: "a0", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 0, end: last},
		{policyRule: policyRule{AppID: "a1", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 17, end: 20},
		{policyRule: policyRule{AppID: "a2", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 1, end: 22},
		{policyRule: policyRule{AppID: "a3", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 17, end: 20},
		{policyRule: policyRule{AppID: "a4", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 4, end: 9},
		{policyRule: policyRule{AppID: "a5", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: last, end: last},
		{policyRule: policyRule{AppID: "a6", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 0, end: 0},
		{policyRule: policyRule{AppID: "a7", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 8, end: 17},
		{policyRule: policyRule{AppID: "a8", Protocol: "tcp", PortMin: 443, PortMax: 443}, start: 17, end: 19},
	}
	index := buildIPIndex(slices.Clone(rules))
	for _, ip := range []uint32{0, 1, 4, 8, 9, 10, 16, 17, 18, 19, 20, 21, 22, 23, last - 1, last} {
		var packed [4]byte
		binary.BigEndian.PutUint32(packed[:], ip)
		got, ok := index.MatchTunnel(netip.AddrFrom4(packed), "tcp", 443)
		if !ok || got.AppID != "a0" {
			t.Fatalf("address %d: got (%q, %v), want (\"a0\", true)", ip, got.AppID, ok)
		}
	}
}

func BenchmarkIndexOverlappingRules(b *testing.B) {
	var rules IPIndex
	for i := range 1000 {
		rules = append(rules, testIPRange(testIPv4(10, 0, 0, byte(i%128)), netip.MustParseAddr("10.0.0.255"), policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp"}))
	}
	index := buildIPIndex(rules)
	ip := netip.MustParseAddr("10.0.0.200")
	b.ReportAllocs()
	for b.Loop() {
		index.MatchTunnel(ip, "tcp", 443)
	}
}

// A single covering rule must not force a scan of every nested miss.
func BenchmarkIndexNestedCover(b *testing.B) {
	rules := make(IPIndex, 1000)
	for j := range rules {
		rules[j] = indexedResource{start: uint32(j), end: uint32(3000 - j)}
	}
	rules[0].end = ^uint32(0)
	rules[0].policyRule = policyRule{Protocol: "tcp", PortMax: 80}
	index := buildIPIndex(rules)
	addr := netip.MustParseAddr("10.0.0.1")
	for b.Loop() {
		if _, ok := index.MatchTunnel(addr, "tcp", 80); !ok {
			b.Fatal("lost covering rule")
		}
	}
}

// Reproduces the offline baseline scale (~130 IP index records across 16 CIDRs
// with 7 repeated port groups each) and compares MatchTunnel against a linear scan.
func BenchmarkIndexBaselineDistribution(b *testing.B) {
	var rules IPIndex
	for seg := range 16 {
		lo := testIPv4(10, byte(seg), 0, 0)
		hi := testIPv4(10, byte(seg), 255, 255)
		for g := range 7 {
			p := uint16(80 + g*100)
			rules = append(rules, testIPRange(lo, hi, policyRule{
				AppID: fmt.Sprintf("seg-%d-g-%d", seg, g), Protocol: "tcp", PortMin: p, PortMax: p + 10,
			}))
		}
	}
	for i := range 18 {
		ip := testIPv4(192, 0, 2, byte(i+1))
		rules = append(rules, testIPRange(ip, ip, policyRule{
			AppID: fmt.Sprintf("host-%d", i), Protocol: "tcp", PortMin: 443, PortMax: 443,
		}))
	}
	index := buildIPIndex(slices.Clone(rules))
	hit := testIPv4(10, 15, 128, 1)
	miss := testIPv4(198, 51, 100, 1)
	b.Run("hit", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if got, ok := index.MatchTunnel(hit, "tcp", 685); !ok || got.AppID != "seg-15-g-6" {
				b.Fatalf("hit = (%+v, %t)", got, ok)
			}
		}
	})
	b.Run("miss", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, ok := index.MatchTunnel(miss, "tcp", 443); ok {
				b.Fatal("unexpected miss match")
			}
		}
	})
}
