// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

var domainResourceMatchSink bool

func TestMatchDomainResourcePreservesNormalizedSuffixMatching(t *testing.T) {
	want := DomainResource{AppID: "vpn-app"}
	index := NewDomainIndex(DomainResources{".Example.COM.": {want}})
	got := index.Match("service.example.com")
	if len(got) != 1 || got[0].AppID != want.AppID {
		t.Fatalf("Match() = %#v, want %#v", got, want)
	}
}

func TestDomainResourceMatchRequiresLabelBoundary(t *testing.T) {
	index := NewDomainIndex(DomainResources{"example.com": {{AppID: "vpn"}}})
	for _, host := range []string{"example.com", "service.example.com"} {
		if len(index.Match(host)) == 0 {
			t.Fatalf("expected %s to match", host)
		}
	}
	if len(index.Match("notexample.com")) != 0 {
		t.Fatal("partial label suffix matched domain resource")
	}
}

func TestWildcardDomainResourceRequiresSubdomain(t *testing.T) {
	index := NewDomainIndex(DomainResources{"*.example.com": {{AppID: "vpn"}}})
	if len(index.Match("service.example.com")) == 0 {
		t.Fatal("wildcard did not match subdomain")
	}
	if len(index.Match("example.com")) != 0 {
		t.Fatal("wildcard unexpectedly matched apex domain")
	}
}

func BenchmarkDomainResourceMatch(b *testing.B) {
	resources := make(DomainResources, 1000)
	for i := 0; i < 1000; i++ {
		resources[fmt.Sprintf(".resource-%04d.example", i)] = []DomainResource{{}}
	}
	index := NewDomainIndex(resources)
	const host = "missing.example.com"

	b.Run("index", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			domainResourceMatchSink = len(index.Match(host)) != 0
		}
	})
	b.Run("linear", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			matched := false
			for domain := range resources {
				if strings.HasSuffix(host, NormalizeHostname(domain)) {
					matched = true
					break
				}
			}
			domainResourceMatchSink = matched
		}
	})
}

func TestDomainResourceMatchPrefersMostSpecificDomain(t *testing.T) {
	index := NewDomainIndex(DomainResources{
		".cnki.net":    {{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "wildcard"}},
		"www.cnki.net": {{PortMin: 80, PortMax: 80, Protocol: "tcp", AppID: "exact"}},
	})

	resources := index.Match("www.cnki.net")
	if len(resources) != 2 || resources[0].AppID != "exact" {
		t.Fatalf("Match() = %#v, want exact domain resource first", resources)
	}
	if resource, matched := SelectDomainTunnel(resources, "tcp", 443, nil); !matched || resource.AppID != "wildcard" {
		t.Fatalf("443 match = (%#v, %v), want wildcard fallback", resource, matched)
	}
}

func TestDomainAliasOrderAndWildcardBoundaries(t *testing.T) {
	rules := DomainResources{
		"*.Example.":  {{AppID: "wild-2", Order: 2}},
		".EXAMPLE":    {{AppID: "wild-1", Order: 1}},
		"api.example": {{AppID: "api"}},
	}
	index := NewDomainIndex(rules)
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

func BenchmarkDomainResourceHit(b *testing.B) {
	resources := make(DomainResources)
	for i := range 1000 {
		resources[fmt.Sprintf("service-%d.example", i)] = []DomainResource{{}}
	}
	resources[".example"] = []DomainResource{{}}
	index := NewDomainIndex(resources)
	b.ReportAllocs()
	for b.Loop() {
		domainResourceMatchSink = len(index.Match("service-999.example")) != 0
	}
}

func TestDomainIndexOwnsAddressesAndBreaksCanonicalAliasTies(t *testing.T) {
	ip := net.IP{192, 0, 2, 7}
	resources := DomainResources{
		".Example.": {{AppID: "upper", Addresses: []net.IP{ip}}},
		"*.example": {{AppID: "wild"}},
	}
	index := NewDomainIndex(resources)
	ip[3] = 99
	resources[".Example."][0].Addresses[0] = nil

	rules := index.Match("test.example")
	if len(rules) != 2 || rules[0].AppID != "wild" || rules[1].AppID != "upper" {
		t.Fatalf("canonical alias tie was not resolved by source key: %+v", rules)
	}
	if got := rules[1].Addresses[0]; !got.Equal(net.IP{192, 0, 2, 7}) {
		t.Fatalf("published rule observed mutation of its source: %v", got)
	}
}
