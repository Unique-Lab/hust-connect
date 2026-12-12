// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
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
	domain := SelectDomainTunnel(policy.domain.Match("a.private.example"), "tcp", 443, nil)
	if domain == nil || domain.Order != 1 || !domain.EnableTCPPrefL3 || len(domain.Addresses) != 3 || domain.TraceID == "" {
		t.Fatalf("normalized domain = %#v", domain)
	}
	ip, ok := policy.ip.MatchTunnel(netip.MustParseAddr("192.0.2.41"), "tcp", 443)
	if !ok || ip.TraceID != domain.TraceID+"-ip4" {
		t.Fatalf("normalized IP = %#v, domain source = %s", ip, domain.TraceID)
	}

	deadline := time.After(3 * time.Second)
	var trace strings.Builder
	summary := fmt.Sprintf("stage=policy_parse generation=%d status=accepted", generation)
	waiting := true
	for waiting {
		select {
		case event := <-events:
			trace.WriteString(event)
			trace.WriteByte('\n')
			waiting = !strings.Contains(event, summary)
		case <-deadline:
			t.Fatalf("timed out waiting for policy summary:\n%s", &trace)
		}
	}
	for _, want := range []string{
		"raw_apps=2 raw_addresses=11", "reason=unsupported_access_model", "reason=unsupported_protocol",
		"reason=invalid_port", "reason=invalid_port_range", "reason=invalid_ip_range", "reason=unsupported_domain",
		"reason=unsupported_ipv6", "reason=invalid_address", "addr_pretend_defaulted=true",
		"resource=" + domain.TraceID + " kind=wildcard_domain", "resource=" + ip.TraceID + " source=" + domain.TraceID,
		"ipv4=2 ipv6=1 invalid_resolved_ip=1",
		"addresses_accepted=4 addresses_failed=3 addresses_filtered=4 ip_rules=5 domain_rules=1",
	} {
		if !strings.Contains(trace.String(), want) {
			t.Errorf("policy trace missing %q:\n%s", want, &trace)
		}
	}
	for _, secret := range []string{"private-app", "unpublished-app", "unpublished-model", "private-group", "private.example",
		"ignored.example", "192.0.2.", "198.51.100.", "203.0.113.", "2001:db8", "invalid-ip", "invalid-port", "private-node",
		"unknown-protocol"} {
		if strings.Contains(trace.String(), secret) {
			t.Errorf("policy trace exposed %q:\n%s", secret, &trace)
		}
	}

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
	rules := policy.domain.Match("www.cnki.net")
	for port, name := range map[int]string{443: "https", 80: "http"} {
		got := SelectDomainTunnel(rules, "tcp", port, nil)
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
			resource := SelectDomainTunnel(policy.domain.Match("example.com"), "tcp", 80, nil)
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
	rules := policy.domain.Match("a.example")
	if len(rules) != 2 || rules[0].Order >= rules[1].Order || !rules[0].EnableTCPPrefL3 {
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
	resource, ok := matchL3IPResource(buildIPIndex(resources), destination, "tcp", 443)
	if !ok || resource.AppID != "l3-app" {
		t.Fatalf("L3 match = (%#v, %t), want l3-app", resource, ok)
	}
}
