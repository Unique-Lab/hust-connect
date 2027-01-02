// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestDomainResourceMatchRequiresLabelBoundary(t *testing.T) {
	index := newDomainIndex(DomainResources{"example.com": {{policyRule: policyRule{AppID: "vpn"}}}})
	for _, host := range []string{"example.com", "service.example.com"} {
		if len(slices.Collect(index.Match(host))) == 0 {
			t.Fatalf("expected %s to match", host)
		}
	}
	if len(slices.Collect(index.Match("notexample.com"))) != 0 {
		t.Fatal("partial label suffix matched domain resource")
	}
}

func TestDomainResourceMatchPrefersMostSpecificDomain(t *testing.T) {
	index := newDomainIndex(DomainResources{
		".cnki.net":    {{policyRule: policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "wildcard"}}},
		"www.cnki.net": {{policyRule: policyRule{PortMin: 80, PortMax: 80, Protocol: "tcp", AppID: "exact"}}},
	})

	resources := slices.Collect(index.Match("www.cnki.net"))
	if len(resources) != 2 || resources[0].AppID != "exact" {
		t.Fatalf("Match() = %#v, want exact domain resource first", resources)
	}
	if unexpected := index.SelectTunnel("www.cnki.net", "tcp", 22); unexpected != nil {
		t.Fatalf("wrong port selected %+v", unexpected)
	}
	if resource := index.SelectTunnel("www.cnki.net", "tcp", 443); resource == nil || resource.AppID != "wildcard" {
		t.Fatalf("443 match = %#v, want wildcard fallback", resource)
	}
}

func TestPlainDomainMatchingBoundariesCurrentBehavior(t *testing.T) {
	parentStatic := netip.MustParseAddr("192.0.2.10")
	policy := mustCompilePolicy(t, policyResponse(t, `
		{"id":"plain-parent","accessModel":"L3VPN","addressList":[{"host":"a.example","protocol":"tcp","port":"443","ip":["192.0.2.10"]}]},
		{"id":"exact-port-80","accessModel":"L3VPN","addressList":[{"host":"child.a.example","protocol":"tcp","port":"80"}]},
		{"id":"wild-rule","accessModel":"L3VPN","addressList":[{"host":"*.wild.example","protocol":"tcp","port":"443"}]}`))

	router := &Router{policy: policy}

	// Lock current Match / SelectTunnel behavior across exact, child, multi-level,
	// similar-label, case, trailing dot, wildcard root, and exact port mismatch.
	for _, tc := range []struct {
		name      string
		host      string
		port      int
		wantMatch string
		wantSel   string
	}{
		{"exact", "a.example", 443, "plain-parent", "plain-parent"},
		{"child inherits plain parent", "child.a.example", 443, "exact-port-80,plain-parent", "plain-parent"},
		{"child exact port", "child.a.example", 80, "exact-port-80,plain-parent", "exact-port-80"},
		{"multi-level inherits plain parent", "x.y.a.example", 443, "plain-parent", "plain-parent"},
		{"similar label excluded", "nota.example", 443, "", ""},
		{"uppercase normalized via policy lookup", "CHILD.A.EXAMPLE", 443, "", ""},
		{"trailing dot not stripped in Match directly", "a.example.", 443, "", ""},
		{"wildcard root excluded", "wild.example", 443, "", ""},
		{"wildcard single child", "sub.wild.example", 443, "wild-rule", "wild-rule"},
		{"wildcard multi-level child", "a.b.wild.example", 443, "wild-rule", "wild-rule"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ids []string
			for rule := range policy.domain.Match(tc.host) {
				ids = append(ids, rule.AppID)
			}
			if got := strings.Join(ids, ","); got != tc.wantMatch {
				t.Fatalf("Match(%q) = %q, want %q", tc.host, got, tc.wantMatch)
			}
			var selID string
			if sel := policy.domain.SelectTunnel(tc.host, "tcp", tc.port); sel != nil {
				selID = sel.AppID
			}
			if selID != tc.wantSel {
				t.Fatalf("SelectTunnel(%q, tcp, %d) = %q, want %q", tc.host, tc.port, selID, tc.wantSel)
			}
		})
	}

	// LookupTUNHost normalizes case and trailing dots, and currently inherits the
	// plain parent rule's static IP for child and multi-level subdomains.
	for _, host := range []string{"a.example", "A.EXAMPLE.", "child.a.example", "CHILD.A.EXAMPLE.", "x.y.a.example"} {
		ips, domain, err := router.LookupTUNHost(t.Context(), host)
		if err != nil || !domain || len(ips) != 1 || ips[0] != parentStatic {
			t.Fatalf("LookupTUNHost(%q) = (%v, %t, %v), want (%s, true, nil)", host, ips, domain, err, parentStatic)
		}
	}
}

func TestDomainAliasOrderAndWildcardBoundaries(t *testing.T) {
	policy := mustCompilePolicy(t, policyResponse(t, `
		{"id":"wild-1","accessModel":"L3VPN","addressList":[{"host":".EXAMPLE","protocol":"tcp","port":"80"}]},
		{"id":"wild-2","accessModel":"L3VPN","addressList":[{"host":"*.Example.","protocol":"tcp","port":"443"}]},
		{"id":"api","accessModel":"L3VPN","addressList":[{"host":"api.example","protocol":"tcp","port":"443"}]}`))
	index := policy.domain
	for _, tc := range []struct{ host, want string }{
		{"example", ""}, {"notexample", ""}, {"a.example", "wild-1,wild-2"}, {"api.example", "api,wild-1,wild-2"},
	} {
		got := slices.Collect(index.Match(tc.host))
		var ids []string
		for _, rule := range got {
			ids = append(ids, rule.AppID)
		}
		if strings.Join(ids, ",") != tc.want {
			t.Fatalf("rules for %s = %v, want %s", tc.host, ids, tc.want)
		}
	}
}

func BenchmarkDomainResourceMatch(b *testing.B) {
	resources := make(DomainResources)
	for i := range 1000 {
		resources[fmt.Sprintf("service-%d.example", i)] = []*DomainResource{{}}
	}
	resources[".example"] = []*DomainResource{{}}
	index := newDomainIndex(resources)
	for host, want := range map[string]int{"service-999.example": 2, "missing.example.com": 0} {
		b.Run(host, func(b *testing.B) {
			b.ReportAllocs()
			count := 0
			for b.Loop() {
				count = 0
				for range index.Match(host) {
					count++
				}
			}
			if count != want {
				b.Fatalf("matched %d rules, want %d", count, want)
			}
		})
	}
}
