// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package routing

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

func TestDialUsesOneDomainRuleAcrossAddresses(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
	rules := policy.DomainResources{"a.example": {
		{Protocol: "tcp", PortMin: 80, PortMax: 80, AppID: "http", Addresses: ips[:1]},
		{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "l3", EnableTCPPrefL3: true},
		{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "https", NodeGroupID: "chosen", Addresses: ips},
	}}
	stack := &capturingStack{failFirst: true}
	dialer := New(stack, nil, rules, nil)
	defer dialer.Close()
	if _, err := dialer.DialContext(context.Background(), "tcp", "A.EXAMPLE.:443"); err != nil {
		t.Fatal(err)
	}
	if len(stack.routes) != 2 || stack.routes[0] != stack.routes[1] || stack.routes[0].AppID != "https" || stack.routes[0].Host != "a.example" ||
		!stack.ips[0].Equal(ips[0]) || !stack.ips[1].Equal(ips[1]) {
		t.Fatalf("VPN dials %v, routes %+v", stack.ips, stack.routes)
	}
}

func TestMatchedVPNDomainCannotDialDirect(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []net.IP
		want string
	}{
		{"DNS unavailable", nil, "no gateway DNS"}, {"IPv6 only", []net.IP{net.ParseIP("::1")}, "requires IPv4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := policy.DomainResources{"localhost": {{AppID: "vpn", PortMin: 443, PortMax: 443, Protocol: "tcp", Addresses: tc.ips}}}
			dialer := New(&capturingStack{}, nil, rules, nil)
			defer dialer.Close()
			dialer.direct = func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("physical network dial for VPN name")
				return nil, nil
			}
			_, err := dialer.DialContext(context.Background(), "tcp", "localhost:443")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestOverlappingIPRulesUseFirstEligibleTCPResource(t *testing.T) {
	ip := net.ParseIP("192.0.2.8")
	rules := []policy.IPResource{}
	for _, app := range []string{"l3", "first", "last"} {
		rules = append(rules, policy.IPResource{AppID: app, NodeGroupID: app, IPMin: ip, IPMax: ip, Protocol: "tcp", PortMin: 443, PortMax: 443, EnableTCPPrefL3: app == "l3"})
	}
	stack := &capturingStack{}
	d := New(stack, nil, nil, policy.NewIPIndex(rules))
	if _, err := d.DialContext(context.Background(), "tcp", "192.0.2.8:443"); err != nil {
		t.Fatal(err)
	}
	if len(stack.routes) != 1 || stack.routes[0].AppID != "first" {
		t.Fatalf("routes = %+v", stack.routes)
	}
}

type capturingStack struct {
	routes    []policy.Route
	ips       []net.IP
	failFirst bool
}

func (s *capturingStack) DialTCP(_ context.Context, addr *net.TCPAddr, route policy.Route) (net.Conn, error) {
	s.routes = append(s.routes, route)
	s.ips = append(s.ips, addr.IP)
	if s.failFirst && len(s.routes) == 1 {
		return nil, errors.New("unreachable")
	}
	return nil, nil
}
func (s *capturingStack) DialUDP(context.Context, *net.UDPAddr, policy.Route) (net.Conn, error) {
	return nil, errors.New("unexpected UDP")
}
