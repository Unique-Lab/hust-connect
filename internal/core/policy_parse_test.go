// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/json"
	"fmt"
	"net"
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
	c := &policyParseFixture{}
	if err := c.parseResource(payload); err != nil {
		t.Fatal(err)
	}

	generation := c.PolicyGeneration()
	if generation == 0 {
		t.Fatal("parsed policy has no generation")
	}
	domain, ok := SelectDomainTunnel(c.domainResources[".private.example"], "tcp", 443, nil)
	if !ok || domain.Order != 1 || !domain.EnableTCPPrefL3 || len(domain.Addresses) != 3 || domain.TraceID == "" {
		t.Fatalf("normalized domain = %#v", domain)
	}
	ip, ok := c.resourceIndex.MatchTunnel(net.ParseIP("192.0.2.41"), "tcp", 443)
	if !ok || ip.TraceID != domain.TraceID+"-ip4" || ip.Route().TraceID != ip.TraceID ||
		domain.Route("a.private.example").TraceID != domain.TraceID {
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

	log.SetRouteDebugSink(nil)
	if err := c.parseResource([]byte("{")); err == nil || c.PolicyGeneration() != generation {
		t.Fatalf("rejected policy error = %v, generation = %d, want %d", err, c.PolicyGeneration(), generation)
	}
	if err := c.parseResource([]byte("{}")); err != nil || c.PolicyGeneration() <= generation {
		t.Fatalf("replacement policy error = %v, generation = %d, want greater than %d", err, c.PolicyGeneration(), generation)
	}
}

func TestParseResourcePreservesMultipleRulesForDomain(t *testing.T) {
	var resourceResponse atrust.ClientResource
	appInfo := struct{ Apps []atrust.ResourceApp }{}
	for _, rule := range []struct{ id, group, port string }{
		{id: "https-app", group: "https-group", port: "443"},
		{id: "http-app", group: "http-group", port: "80"},
	} {
		var app atrust.ResourceApp
		app.ID, app.NodeGroupID, app.AccessModel = rule.id, rule.group, "L3VPN"
		app.AddressList = append(app.AddressList, atrust.ResourceAddress{Protocol: "tcp", Port: rule.port, Host: "www.cnki.net"})
		appInfo.Apps = append(appInfo.Apps, app)
	}
	resourceResponse.Data.AppList.Data.AppInfo = append(resourceResponse.Data.AppList.Data.AppInfo, appInfo)
	resource, err := json.Marshal(resourceResponse)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	c := &policyParseFixture{}
	if err := c.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}

	rules := c.domainResources["www.cnki.net"]
	if len(rules) != 2 {
		t.Fatalf("domain rules = %#v, want 2 rules", rules)
	}
	if got, ok := SelectDomainTunnel(rules, "tcp", 443, nil); !ok || got.AppID != "https-app" || got.NodeGroupID != "https-group" {
		t.Fatalf("443 rule = (%#v, %v), want https app metadata", got, ok)
	}
	if got, ok := SelectDomainTunnel(rules, "tcp", 80, nil); !ok || got.AppID != "http-app" || got.NodeGroupID != "http-group" {
		t.Fatalf("80 rule = (%#v, %v), want http app metadata", got, ok)
	}
}

func TestParseResourcePreservesAddrPretendForDomain(t *testing.T) {
	resourceResponse := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"tcp-app","NodeGroupID":"tcp-group","AccessModel":"L3VPN","addrPretend":true,"AddressList":[{"Protocol":"tcp","Port":"80","Host":"speedtest.example"}]}]}]}}}}`)
	c := &policyParseFixture{}
	if err := c.parseResource(resourceResponse); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}

	resource, ok := SelectDomainTunnel(c.domainResources["speedtest.example"], "tcp", 80, nil)
	if !ok || !resource.AddrPretend {
		t.Fatalf("domain resource = (%#v, %t), want AddrPretend", resource, ok)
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
			resourceResponse := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"app","AccessModel":"L3VPN"` + test.field + `,"AddressList":[{"Protocol":"tcp","Port":"80","Host":"example.com"}]}]}]}}}}`)
			c := &policyParseFixture{}
			if err := c.parseResource(resourceResponse); err != nil {
				t.Fatalf("parseResource() error = %v", err)
			}
			resource, ok := SelectDomainTunnel(c.domainResources["example.com"], "tcp", 80, nil)
			if !ok || resource.AddrPretend != test.want {
				t.Fatalf("AddrPretend = (%t, %t), want %t", resource.AddrPretend, ok, test.want)
			}
		})
	}
}

func TestParseResourcePreservesTCPPrefL3ForDomainAndResolvedIP(t *testing.T) {
	var resourceResponse atrust.ClientResource
	resourceResponse.Data.AppList.Data.AppInfo = append(resourceResponse.Data.AppList.Data.AppInfo, struct{ Apps []atrust.ResourceApp }{
		Apps: []atrust.ResourceApp{{
			ID: "l3-app", NodeGroupID: "l3-group", AccessModel: "L3VPN", EnableTCPPrefL3: true,
			AddressList: []atrust.ResourceAddress{{Protocol: "tcp", Port: "443", Host: "internal.example", IP: []string{"10.0.0.42"}}},
		}},
	})
	resource, err := json.Marshal(resourceResponse)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	c := &policyParseFixture{}
	if err := c.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}
	domainResource, ok := SelectDomainTunnel(c.domainResources["internal.example"], "tcp", 443, nil)
	if !ok || !domainResource.EnableTCPPrefL3 {
		t.Fatalf("domain resource = (%#v, %t), want TCP-prefers-L3", domainResource, ok)
	}
	ipResource, ok := c.resourceIndex.MatchTunnel(net.ParseIP("10.0.0.42"), "tcp", 443)
	if !ok || !ipResource.EnableTCPPrefL3 || ipResource.AppID != "l3-app" {
		t.Fatalf("resolved IP resource = (%#v, %t), want l3-app TCP-prefers-L3", ipResource, ok)
	}
}

func TestParseResourceIgnoresUnsupportedAccessModel(t *testing.T) {
	var resourceResponse atrust.ClientResource
	resourceResponse.Data.AppList.Data.AppInfo = append(resourceResponse.Data.AppList.Data.AppInfo, struct{ Apps []atrust.ResourceApp }{
		Apps: []atrust.ResourceApp{{
			ID: "web-app", AccessModel: "WEB", AddressList: []atrust.ResourceAddress{{Protocol: "tcp", Port: "443", Host: "10.0.0.42"}},
		}},
	})
	resource, err := json.Marshal(resourceResponse)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	c := &policyParseFixture{}
	if err := c.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}
	if _, ok := c.resourceIndex.MatchTunnel(net.ParseIP("10.0.0.42"), "tcp", 443); ok {
		t.Fatal("unsupported access model unexpectedly became an L3VPN resource")
	}
}

func TestParseDomainAddressesRetainRuleOrderAndOwnership(t *testing.T) {
	resourceResponse := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"app","AccessModel":"L3VPN","AddressList":[
		{"Protocol":"tcp","Port":"443","Host":"A.Example.","IP":["192.0.2.1","192.0.2.2"]},
		{"Protocol":"tcp","Port":"80","Host":"a.example","IP":["192.0.2.9"]},
		{"Protocol":"tcp","Port":"80-79","Host":"a.example","IP":["192.0.2.10"]}
	]}]}]}}}}`)
	c := &policyParseFixture{}
	if err := c.parseResource(resourceResponse); err != nil {
		t.Fatal(err)
	}
	rules := c.domainResources["a.example"]
	if len(c.domainResources) != 1 || len(rules) != 2 || rules[0].Order >= rules[1].Order {
		t.Fatalf("unordered rules: %+v", c.domainResources)
	}
	if len(rules[0].Addresses) != 2 || !rules[0].Addresses[0].Equal(net.ParseIP("192.0.2.1")) || len(rules[1].Addresses) != 1 || !rules[1].Addresses[0].Equal(net.ParseIP("192.0.2.9")) {
		t.Fatalf("unexpected DNS records: %+v", rules)
	}
}

type policyParseFixture struct {
	generation      uint64
	domainResources DomainResources
	resourceIndex   *IPIndex
}

func (c *policyParseFixture) parseResource(payload []byte) error {
	resource, err := atrust.ParseResource(payload, "")
	if err != nil {
		return err
	}
	c.resourceIndex, c.domainResources = parsePolicyResource(resource)
	c.generation = resource.Generation
	return nil
}

func (c *policyParseFixture) PolicyGeneration() uint64 { return c.generation }

func TestL3TunnelAcceptsTCPOnlyWhenResourcePrefersL3(t *testing.T) {
	destination := net.IPv4(10, 0, 0, 42)
	resources := []IPResource{
		{IPMin: destination, IPMax: destination, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "tcp-app"},
		{IPMin: destination, IPMax: destination, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "l3-app", EnableTCPPrefL3: true},
	}
	resource, ok := matchL3IPResource(NewIPIndex(resources), destination, "tcp", 443)
	if !ok || resource.AppID != "l3-app" {
		t.Fatalf("L3 match = (%#v, %t), want l3-app", resource, ok)
	}
}
