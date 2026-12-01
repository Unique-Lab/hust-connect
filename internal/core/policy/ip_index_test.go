// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"fmt"
	"net"
	"testing"
)

func TestIndexPreservesFirstMatchingResource(t *testing.T) {
	index := NewIPIndex([]IPResource{
		{IPMin: net.IPv4(10, 0, 0, 0), IPMax: net.IPv4(10, 0, 0, 255), PortMin: 1, PortMax: 65535, Protocol: "all", AppID: "first"},
		{IPMin: net.IPv4(10, 0, 0, 42), IPMax: net.IPv4(10, 0, 0, 42), PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "more-specific"},
	})
	resource, ok := index.Match(net.IPv4(10, 0, 0, 42), "tcp", 443)
	if !ok {
		t.Fatal("overlapping resource did not match")
	}
	if resource.AppID != "first" {
		t.Fatalf("matched AppID = %q, want first rule", resource.AppID)
	}
}

func TestIndexCanPreserveLastMatchingResource(t *testing.T) {
	index := NewIPIndex([]IPResource{
		{IPMin: net.IPv4(10, 0, 0, 0), IPMax: net.IPv4(10, 0, 0, 255), PortMin: 1, PortMax: 65535, Protocol: "all", AppID: "first"},
		{IPMin: net.IPv4(10, 0, 0, 42), IPMax: net.IPv4(10, 0, 0, 42), PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "last"},
	})
	resource, ok := index.MatchLast(net.IPv4(10, 0, 0, 42), "tcp", 443)
	if !ok {
		t.Fatal("overlapping resource did not match")
	}
	if resource.AppID != "last" {
		t.Fatalf("matched AppID = %q, want last rule", resource.AppID)
	}
}

func TestIndexCanFilterMatchingResources(t *testing.T) {
	index := NewIPIndex([]IPResource{
		{IPMin: net.IPv4(10, 0, 0, 42), IPMax: net.IPv4(10, 0, 0, 42), PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "tcp-tunnel"},
		{IPMin: net.IPv4(10, 0, 0, 42), IPMax: net.IPv4(10, 0, 0, 42), PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "l3", EnableTCPPrefL3: true},
	})
	resource, ok := index.MatchLastWhere(net.IPv4(10, 0, 0, 42), "tcp", 443, func(resource IPResource) bool {
		return !resource.EnableTCPPrefL3
	})
	if !ok || resource.AppID != "tcp-tunnel" {
		t.Fatalf("filtered match = (%#v, %t), want tcp-tunnel", resource, ok)
	}
}

func TestNilIndexDoesNotMatch(t *testing.T) {
	var index *IPIndex
	if _, ok := index.Match(net.IPv4(10, 0, 0, 1), "tcp", 443); ok {
		t.Fatal("nil index unexpectedly matched a resource")
	}
}

func BenchmarkIndexMatch(b *testing.B) {
	for _, resourceCount := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("rules_%d", resourceCount), func(b *testing.B) {
			resources := make([]IPResource, resourceCount)
			for i := range resources {
				ip := net.IPv4(10, byte(i>>8), byte(i), 1)
				resources[i] = IPResource{IPMin: ip, IPMax: ip, PortMin: 443, PortMax: 443, Protocol: "tcp"}
			}
			index := NewIPIndex(resources)
			target := resources[len(resources)-1].IPMin
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, ok := index.Match(target, "tcp", 443); !ok {
					b.Fatal("target did not match")
				}
			}
		})
	}
}

func TestTunnelIndexMatchesLinearGatewayOrder(t *testing.T) {
	var rules []IPResource
	for i := range 40 {
		lo := byte(i * 7 % 32)
		rules = append(rules, IPResource{
			IPMin: net.IPv4(10, 0, 0, lo), IPMax: net.IPv4(10, 0, 0, lo+byte(i%15)), PortMin: 80 + i%3, PortMax: 81 + i%3,
			Protocol: []string{"tcp", "udp", "all"}[i%3], EnableTCPPrefL3: i%2 == 0, AppID: fmt.Sprint(i),
		})
	}
	index := NewIPIndex(rules)
	for last := range 49 {
		for port := 79; port <= 84; port++ {
			for _, proto := range []string{"tcp", "udp"} {
				ip := net.IPv4(10, 0, 0, byte(last))
				want := ""
				for _, rule := range rules {
					if byte(last) < rule.IPMin.To4()[3] || byte(last) > rule.IPMax.To4()[3] ||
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
	var rules []IPResource
	for i := range 1000 {
		rules = append(rules, IPResource{
			IPMin: net.IPv4(10, 0, 0, byte(i%128)), IPMax: net.IPv4(10, 0, 0, 255), PortMin: 443, PortMax: 443, Protocol: "tcp",
		})
	}
	index := NewIPIndex(rules)
	ip := net.IPv4(10, 0, 0, 200)
	b.ReportAllocs()
	for b.Loop() {
		index.MatchTunnel(ip, "tcp", 443)
	}
}

func TestMatchesIPResourcePreservesRangePortAndProtocolRules(t *testing.T) {
	resources := []IPResource{{
		IPMin:    net.IPv4(10, 0, 0, 1),
		IPMax:    net.IPv4(10, 0, 0, 10),
		PortMin:  443,
		PortMax:  443,
		Protocol: "tcp",
	}}
	index := NewIPIndex(resources)

	tests := []struct {
		name    string
		ip      net.IP
		network string
		port    int
		want    bool
	}{
		{name: "match", ip: net.IPv4(10, 0, 0, 5), network: "tcp", port: 443, want: true},
		{name: "outside range", ip: net.IPv4(10, 0, 0, 11), network: "tcp", port: 443},
		{name: "wrong port", ip: net.IPv4(10, 0, 0, 5), network: "tcp", port: 80},
		{name: "wrong protocol", ip: net.IPv4(10, 0, 0, 5), network: "udp", port: 443},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, got := index.MatchTunnel(test.ip, test.network, test.port); got != test.want {
				t.Fatalf("MatchTunnel() = %v, want %v", got, test.want)
			}
		})
	}
}
