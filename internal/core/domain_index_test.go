// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"fmt"
	"strings"
	"testing"
)

func TestDomainResourceMatchRequiresLabelBoundary(t *testing.T) {
	index := newDomainIndex(DomainResources{"example.com": {{policyRule: policyRule{AppID: "vpn"}}}})
	for _, host := range []string{"example.com", "service.example.com"} {
		if len(index.Match(host)) == 0 {
			t.Fatalf("expected %s to match", host)
		}
	}
	if len(index.Match("notexample.com")) != 0 {
		t.Fatal("partial label suffix matched domain resource")
	}
}

func TestDomainResourceMatchPrefersMostSpecificDomain(t *testing.T) {
	index := newDomainIndex(DomainResources{
		".cnki.net":    {{policyRule: policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "wildcard"}}},
		"www.cnki.net": {{policyRule: policyRule{PortMin: 80, PortMax: 80, Protocol: "tcp", AppID: "exact"}}},
	})

	resources := index.Match("www.cnki.net")
	if len(resources) != 2 || resources[0].AppID != "exact" {
		t.Fatalf("Match() = %#v, want exact domain resource first", resources)
	}
	if unexpected := SelectDomainTunnel(resources, "tcp", 22, nil); unexpected != nil {
		t.Fatalf("wrong port selected %+v", unexpected)
	}
	if resource := SelectDomainTunnel(resources, "tcp", 443, nil); resource == nil || resource.AppID != "wildcard" {
		t.Fatalf("443 match = %#v, want wildcard fallback", resource)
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
		got := index.Match(tc.host)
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
	for _, host := range []string{"service-999.example", "missing.example.com"} {
		b.Run(host, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				index.Match(host)
			}
		})
	}
}
