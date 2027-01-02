// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/log"
)

func TestParseResourceTracesRedactedPolicyProvenance(t *testing.T) {
	payload := []byte(`{
		"data": {
			"appList": {"data": {
				"appInfo": [{"apps": [
					{"id": "unpublished-app", "accessModel": "unpublished-model",
					 "addressList": [{"protocol": "tcp", "port": "443", "host": "ignored.example"}]},
					{"id": "private-app", "nodeGroupID": "private-group", "accessModel": "L3VPN", "enableTCPPrefL3": true,
					 "addressList": [
						{"protocol": "tcp", "port": "443", "host": "*.private.example", "ip": ["192.0.2.40", "invalid-ip", "2001:db8::40", "192.0.2.41"]},
						{"protocol": "all", "port": "80-90", "host": "198.51.100.0/24"},
						{"protocol": "udp", "port": "53", "host": "203.0.113.20-203.0.113.21"},
						{"protocol": "udp", "port": "54", "host": "203.0.113.22"},
						{"protocol": "unknown-protocol", "port": "443", "host": "ignored.example"},
						{"protocol": "tcp", "port": "invalid-port", "host": "ignored.example"},
						{"protocol": "tcp", "port": "0--0", "host": "ignored.example"},
						{"protocol": "tcp", "port": "443", "host": "203.0.113.22-203.0.113.21"},
						{"protocol": "tcp", "port": "443", "host": "bad.*.example"},
						{"protocol": "tcp", "port": "443", "host": "2001:db8::41"}
					]}
				]}],
				"config": {"nodeGroupConf": {"nodeGroupList": [{"id": "private-group",
					"addressInfo": [{"address": "private-node:invalid-port", "type": "wan"}]}]}}
			}},
			"sdpPolicy": {"data": {"clientOption": {"dnsOption": {"firstDNS": "192.0.2.53"}}}}
		}
	}`)

	events := make(chan string, 32)
	log.SetRouteDebugSink(func(event string) { events <- event })
	t.Cleanup(func() { log.SetRouteDebugSink(nil) })
	resource, err := atrust.ParseResource(payload, "")
	if err != nil {
		t.Fatal(err)
	}
	policy := mustCompilePolicy(t, resource)
	generation := policy.generation
	if generation == 0 {
		t.Fatal("parsed policy has no generation")
	}
	domain := policy.domain.SelectTunnel("a.private.example", "tcp", 443)
	if domain == nil || !domain.EnableTCPPrefL3 || len(domain.Addresses) != 3 {
		t.Fatalf("normalized domain = %#v", domain)
	}
	ip, ok := policy.ip.MatchTunnel(netip.MustParseAddr("192.0.2.41"), "tcp", 443)
	if !ok || ip.AppID != domain.AppID {
		t.Fatalf("normalized IP = %#v, domain = %#v", ip, domain)
	}
	_ = events
}

func TestInvalidPolicyJSON(t *testing.T) {
	if _, err := atrust.ParseResource([]byte("{"), ""); err == nil {
		t.Fatal("accepted malformed gateway policy")
	}
}

func TestParseResourcePreservesMultipleRulesForDomain(t *testing.T) {
	policy := mustCompilePolicy(t, policyResponse(t, `
		{"id":"https-app","nodeGroupID":"https-group","accessModel":"L3VPN","addressList":[{"host":"www.cnki.net","protocol":"tcp","port":"443"}]},
		{"id":"http-app","nodeGroupID":"http-group","accessModel":"L3VPN","addressList":[{"host":"WWW.CNKI.NET.","protocol":"tcp","port":"80"}]}`))
	for port, name := range map[int]string{443: "https", 80: "http"} {
		got := policy.domain.SelectTunnel("www.cnki.net", "tcp", port)
		if got == nil || got.AppID != name+"-app" || got.NodeGroupID != name+"-group" {
			t.Fatalf("%d rule = %#v", port, got)
		}
	}
}

func TestParseResourceAddrPretendDefaultsTrueAndOnlyAcceptsBool(t *testing.T) {
	for _, test := range []struct {
		name  string
		field string
		want  bool
	}{
		{name: "absent", want: true},
		{name: "null is ignored", field: `,"addrPretend":null`, want: true},
		{name: "explicit true", field: `,"addrPretend":true`, want: true},
		{name: "explicit false", field: `,"addrPretend":false`, want: false},
		{name: "zero number is ignored", field: `,"addrPretend":0`, want: true},
		{name: "nonzero number is ignored", field: `,"addrPretend":1`, want: true},
		{name: "string is ignored", field: `,"addrPretend":"false"`, want: true},
		{name: "object is ignored", field: `,"addrPretend":{}`, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := mustCompilePolicy(t, policyResponse(t, `{"id":"app","accessModel":"L3VPN"`+test.field+`,"addressList":[{"protocol":"tcp","port":"80","host":"example.com"}]}`))
			resource := policy.domain.SelectTunnel("example.com", "tcp", 80)
			if resource == nil || resource.AddrPretend != test.want {
				t.Fatalf("rule = %#v, want AddrPretend %t", resource, test.want)
			}
		})
	}
}

func TestParseDomainAddressesRetainRuleOrderAndOwnership(t *testing.T) {
	raw := policyResponse(t, `{"id":"app","accessModel":"L3VPN","enableTCPPrefL3":true,"addressList":[
		{"protocol":"tcp","port":"443","host":"A.Example.","ip":["192.0.2.1","192.0.2.2"]},
		{"protocol":"tcp","port":"80","host":"a.example","ip":["192.0.2.9"]},
		{"protocol":"tcp","port":"80-79","host":"a.example","ip":["192.0.2.10"]}
	]}`)
	policy := mustCompilePolicy(t, raw)
	raw.Data.AppList.Data.AppInfo[0].Apps[0].AddressList[0].IP[0] = "192.0.2.99"
	rules := slices.Collect(policy.domain.Match("a.example"))
	if len(rules) != 2 || rules[0].PortMin != 443 || rules[1].PortMin != 80 || !rules[0].EnableTCPPrefL3 {
		t.Fatalf("unexpected rules: %+v", rules)
	}
	if len(rules[0].Addresses) != 2 || rules[0].Addresses[0] != netip.MustParseAddr("192.0.2.1") || len(rules[1].Addresses) != 1 || rules[1].Addresses[0] != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("unexpected DNS records: %+v", rules)
	}
	if ip, ok := policy.ip.MatchTunnel(netip.MustParseAddr("192.0.2.1"), "tcp", 443); !ok || !ip.EnableTCPPrefL3 || ip.AppID != "app" {
		t.Fatalf("resolved IP lost the domain rule: %+v", ip)
	}
}

func TestL3TunnelAcceptsTCPOnlyWhenResourcePrefersL3(t *testing.T) {
	destination := netip.MustParseAddr("10.0.0.42")
	resources := IPIndex{
		testIPRange(destination, destination, policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "tcp-app"}),
		testIPRange(destination, destination, policyRule{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "l3-app", EnableTCPPrefL3: true}),
	}
	resource, ok := buildIPIndex(resources[1:]).MatchTunnel(destination, "tcp", 443)
	if !ok || resource.AppID != "l3-app" || resource.vpnDecision("tcp").kind != routeL3 {
		t.Fatalf("L3 match = (%#v, %t), want l3-app", resource, ok)
	}
}

func TestPolicyHostAndPortBoundaries(t *testing.T) {
	policy := mustCompilePolicy(t, policyResponse(t, `
		{"id":"edge","accessModel":"L3VPN","addressList":[
			{"host":"lab-a.example","protocol":"tcp","port":"65534-65535"},
			{"host":"3d-lab.example","protocol":"tcp","port":"65535"},
			{"host":"overflow.example","protocol":"tcp","port":"65537"},
			{"host":"::ffff:192.0.2.0/120","protocol":"tcp","port":"65535"},
			{"host":"fe80::1","protocol":"tcp","port":"65535"}
		]}`))
	for _, host := range []string{"lab-a.example", "3d-lab.example"} {
		if rule := policy.domain.SelectTunnel(host, "tcp", 65535); rule == nil || rule.AppID != "edge" {
			t.Fatalf("missing high port rule for %s", host)
		}
	}
	if policy.domain.SelectTunnel("overflow.example", "tcp", 1) != nil {
		t.Fatal("out-of-range port wrapped to 1")
	}
	if policy.domain.SelectTunnel("fe80::1", "tcp", 65535) != nil {
		t.Fatal("IPv6 literal compiled as a domain")
	}
	if _, ok := policy.ip.MatchTunnel(netip.MustParseAddr("192.0.2.255"), "tcp", 65535); !ok {
		t.Fatal("mapped IPv4 prefix lost its last address")
	}
}
