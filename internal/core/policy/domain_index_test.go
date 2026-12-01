// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"fmt"
	"strings"
	"testing"
)

var domainResourceMatchSink bool

func TestMatchDomainResourcePreservesNormalizedSuffixMatching(t *testing.T) {
	want := DomainResource{AppID: "vpn-app"}
	index := NewDomainIndex(DomainResources{".Example.COM.": {want}})
	domain, got, ok := index.Match("service.example.com")
	if !ok {
		t.Fatal("matchDomainResource() did not find normalized suffix")
	}
	if domain != ".Example.COM." || len(got) != 1 || got[0].AppID != want.AppID {
		t.Fatalf("matchDomainResource() = (%q, %#v), want original domain and %#v", domain, got, want)
	}
}

func TestDomainResourceMatchRequiresLabelBoundary(t *testing.T) {
	index := NewDomainIndex(DomainResources{"example.com": {{AppID: "vpn"}}})
	for _, host := range []string{"example.com", "service.example.com"} {
		if _, _, ok := index.Match(host); !ok {
			t.Fatalf("expected %s to match", host)
		}
	}
	if _, _, ok := index.Match("notexample.com"); ok {
		t.Fatal("partial label suffix matched domain resource")
	}
}

func TestWildcardDomainResourceRequiresSubdomain(t *testing.T) {
	index := NewDomainIndex(DomainResources{"*.example.com": {{AppID: "vpn"}}})
	if _, _, ok := index.Match("service.example.com"); !ok {
		t.Fatal("wildcard did not match subdomain")
	}
	if _, _, ok := index.Match("example.com"); ok {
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
			_, _, domainResourceMatchSink = index.Match(host)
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

	domain, resources, ok := index.Match("www.cnki.net")
	if !ok || domain != "www.cnki.net" || len(resources) != 2 || resources[0].AppID != "exact" {
		t.Fatalf("Match() = (%q, %#v, %v), want exact domain resource", domain, resources, ok)
	}
	if resource, matched := MatchDomainResource(resources, "tcp", 443); !matched || resource.AppID != "wildcard" {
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
		_, got, _ := index.Match(tc.host)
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
		_, _, domainResourceMatchSink = index.Match("service-999.example")
	}
}
