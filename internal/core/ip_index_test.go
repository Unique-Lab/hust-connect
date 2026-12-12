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
		testIPRange(ip, ip, policyRule{TraceID: "l3", PortMin: 443, PortMax: 443, Protocol: "all", EnableTCPPrefL3: true}),
		testIPRange(ip, ip, policyRule{TraceID: "port-mismatch", PortMin: 80, PortMax: 80, Protocol: "tcp"}),
		testIPRange(ip, netip.MustParseAddr("192.0.2.16"), policyRule{TraceID: "first-tcp", PortMin: 443, PortMax: 443, Protocol: "tcp"}),
		testIPRange(ip, ip, policyRule{TraceID: "udp", PortMin: 443, PortMax: 443, Protocol: "udp"}),
		testIPRange(netip.MustParseAddr("192.0.2.0"), ip, policyRule{TraceID: "last-tcp", PortMin: 443, PortMax: 443, Protocol: "tcp"}),
		testIPRange(netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("192.0.2.16"), policyRule{TraceID: "outside", PortMin: 443, PortMax: 443, Protocol: "tcp"}),
	})
	report := map[string]Candidate{}
	winner, found := index.SelectTunnel(ip, "tcp", 443, func(candidate Candidate) {
		report[candidate.TraceID] = candidate
	})
	if !found || winner.TraceID != "first-tcp" {
		t.Fatalf("got %q, want first TCP tunnel rule", winner.TraceID)
	}
	if len(report) != 5 || report["port-mismatch"].Result != "port_mismatch" || report["udp"].Result != "protocol_mismatch" {
		t.Fatalf("candidate results = %+v", report)
	}
	first := report["first-tcp"]
	if !first.Matched() || first.IPWidth != 9 || first.RuleOrder != 2 ||
		!first.Rank.Before(report["last-tcp"].Rank) || !report["last-tcp"].Rank.Before(report["l3"].Rank) {
		t.Fatalf("candidate ranks = %+v", report)
	}
}

func TestL3ICMPMatchesAllWithoutPort(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	index := buildIPIndex(IPIndex{testIPRange(ip, ip, policyRule{AppID: "ping", Protocol: "all", PortMin: 80, PortMax: 80})})
	if route, ok := matchL3IPResource(index, ip, "icmp", -1); !ok || route.AppID != "ping" {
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
		rules = append(rules, testIPRange(testIPv4(10, 0, 0, lo), testIPv4(10, 0, 0, lo+byte(i%15)), policyRule{PortMin: 80 + i%3, PortMax: 81 + i%3,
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
						port < rule.PortMin || port > rule.PortMax || (rule.Protocol != "all" && rule.Protocol != proto) {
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
