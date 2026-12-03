// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestDialUsesOneDomainRuleAcrossAddresses(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
	rules := DomainResources{"a.example": {
		{Protocol: "tcp", PortMin: 80, PortMax: 80, AppID: "http", Addresses: ips[:1]},
		{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "l3", EnableTCPPrefL3: true},
		{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "https", NodeGroupID: "chosen", Addresses: ips},
	}}
	stack := &capturingStack{failFirst: true}
	dialer := newRouter(stack, nil, rules, nil)
	defer dialer.Close()
	if _, err := dialer.dialContext(context.Background(), "tcp", "A.EXAMPLE.:443", false); err != nil {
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
			rules := DomainResources{"localhost": {{AppID: "vpn", PortMin: 443, PortMax: 443, Protocol: "tcp", Addresses: tc.ips}}}
			dialer := newRouter(&capturingStack{}, nil, rules, nil)
			defer dialer.Close()
			dialer.direct = func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("physical network dial for VPN name")
				return nil, nil
			}
			_, err := dialer.dialContext(context.Background(), "tcp", "localhost:443", false)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestOverlappingIPRulesUseFirstEligibleTCPResource(t *testing.T) {
	ip := net.ParseIP("192.0.2.8")
	rules := []IPResource{}
	for _, app := range []string{"l3", "first", "last"} {
		rules = append(rules, IPResource{AppID: app, NodeGroupID: app, IPMin: ip, IPMax: ip, Protocol: "tcp", PortMin: 443, PortMax: 443, EnableTCPPrefL3: app == "l3"})
	}
	stack := &capturingStack{}
	d := newRouter(stack, nil, nil, NewIPIndex(rules))
	if _, err := d.dialContext(context.Background(), "tcp", "192.0.2.8:443", false); err != nil {
		t.Fatal(err)
	}
	if len(stack.routes) != 1 || stack.routes[0].AppID != "first" {
		t.Fatalf("routes = %+v", stack.routes)
	}
}

type capturingStack struct {
	routes        []Route
	ips           []net.IP
	lastTransport routeKind
	failFirst     bool
}

func (s *capturingStack) DialTCPTunnel(_ context.Context, addr *net.TCPAddr, route Route) (net.Conn, error) {
	s.lastTransport = routeTCP
	return s.capture(addr.IP, route)
}

func (s *capturingStack) DialL3TCP(_ context.Context, addr *net.TCPAddr, route Route) (net.Conn, error) {
	s.lastTransport = routeL3
	return s.capture(addr.IP, route)
}

func (s *capturingStack) DialUDP(_ context.Context, addr *net.UDPAddr, route Route) (net.Conn, error) {
	s.lastTransport = routeL3
	return s.capture(addr.IP, route)
}

func (s *capturingStack) capture(ip net.IP, route Route) (net.Conn, error) {
	s.routes = append(s.routes, route)
	s.ips = append(s.ips, ip)
	if s.failFirst && len(s.routes) == 1 {
		return nil, errors.New("unreachable")
	}
	return nil, nil
}

func newRouter(stack Stack, servers []string, resources DomainResources, index *IPIndex) *Router {
	return newRouterWithUnderlay(stack, servers, resources, index, (&net.Dialer{}).DialContext, nil)
}

func newRouterWithUnderlay(stack Stack, servers []string, resources DomainResources, index *IPIndex, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
	snapshot := newPolicySnapshot(0, index, resources)
	snapshot.dnsServers = servers
	return newSessionRouter(stack, snapshot, dial, resolver)
}

func TestRouterRejectsUnsupportedTransport(t *testing.T) {
	router := &Router{direct: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unsupported transport reached the direct dialer")
		return nil, nil
	}}
	if _, err := router.dialContext(t.Context(), "unix", "/tmp/test.sock", false); err == nil {
		t.Fatal("unexpected success for unsupported transport")
	}
}
