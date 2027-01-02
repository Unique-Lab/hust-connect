// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
)

func TestDialUsesOneDomainRuleAcrossAddresses(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	rules := DomainResources{"a.example": {
		{policyRule: policyRule{Protocol: "tcp", PortMin: 80, PortMax: 80, AppID: "http"}, Addresses: ips[:1]},
		{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "l3", EnableTCPPrefL3: true}},
		{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "https", NodeGroupID: "chosen"}, AddrPretend: true, Addresses: ips},
	}}
	stack := &capturingStack{failFirst: true}
	dialer := newRouter(stack, nil, rules, nil)
	defer dialer.Close()
	if _, err := dialer.dialContext(context.Background(), "tcp", "A.EXAMPLE.:443"); err != nil {
		t.Fatal(err)
	}
	want := atrust.TCPRoute{AppID: "https", NodeGroupID: "chosen", Host: "a.example", AddrPretend: true}
	if len(stack.routes) != 2 || stack.routes[0] != want || stack.routes[1] != want ||
		stack.ips[0] != ips[0] || stack.ips[1] != ips[1] {
		t.Fatalf("VPN dials %v, routes %+v", stack.ips, stack.routes)
	}
}

func (s *capturingStack) QueryDNS(context.Context, netip.Addr, atrust.L3Route, []byte) ([]byte, error) {
	return nil, errors.New("unexpected DNS query")
}

func TestMatchedVPNDomainCannotDialDirect(t *testing.T) {
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
		want string
	}{
		{"DNS unavailable", nil, "no gateway DNS"}, {"IPv6 only", []netip.Addr{netip.MustParseAddr("::1")}, "requires IPv4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := DomainResources{"localhost": {{policyRule: policyRule{AppID: "vpn", PortMin: 443, PortMax: 443, Protocol: "tcp"}, Addresses: tc.ips}}}
			dialer := newRouter(&capturingStack{}, nil, rules, nil)
			defer dialer.Close()
			dialer.direct = func(context.Context, string, string) (net.Conn, error) {
				t.Fatal("physical network dial for VPN name")
				return nil, nil
			}
			_, err := dialer.dialContext(context.Background(), "tcp", "localhost:443")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

type routeKind string

const (
	routeDirect routeKind = "direct"
	routeTCP    routeKind = "atrust_tcp"
	routeL3     routeKind = "atrust_l3"
	routeReject routeKind = "reject"
)

type capturingStack struct {
	routes        []atrust.TCPRoute
	ips           []netip.Addr
	lastTransport routeKind
	failFirst     bool
}

func (s *capturingStack) DialTCP(_ context.Context, dest netip.AddrPort, route atrust.TCPRoute) (net.Conn, error) {
	s.lastTransport = routeTCP
	ip := dest.Addr()
	s.routes = append(s.routes, route)
	s.ips = append(s.ips, ip)
	if s.failFirst && len(s.routes) == 1 {
		return nil, errors.New("unreachable")
	}
	return nil, nil
}

func newRouter(stack vpnDialer, servers []string, resources DomainResources, index IPIndex) *Router {
	return newRouterWithUnderlay(stack, servers, resources, index, (&net.Dialer{}).DialContext, nil)
}

func newRouterWithUnderlay(stack vpnDialer, servers []string, resources DomainResources, index IPIndex, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
	snapshot := policySnapshot{ip: index, domain: newDomainIndex(resources), dnsServers: servers}
	return newSessionRouter(stack, snapshot, dial, resolver)
}

func TestRouterRejectsUnsupportedTransport(t *testing.T) {
	router := &Router{direct: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unsupported transport reached the direct dialer")
		return nil, nil
	}}
	if _, err := router.dialContext(t.Context(), "unix", "127.0.0.1:443"); err == nil {
		t.Fatal("unexpected success for unsupported transport")
	}
}

func TestRouteDispatch(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.8")
	ipRules := IPIndex{
		testIPRange(ip, ip, policyRule{AppID: "l3-first", Protocol: "tcp", PortMin: 443, PortMax: 443, EnableTCPPrefL3: true}),
		testIPRange(netip.MustParseAddr("192.0.2.0"), netip.MustParseAddr("192.0.2.255"), policyRule{AppID: "non-l3-first", Protocol: "all", PortMin: 443, PortMax: 8443}),
		testIPRange(ip, ip, policyRule{AppID: "non-l3-last", Protocol: "tcp", PortMin: 443, PortMax: 443}),
	}
	exact := []*DomainResource{
		{policyRule: policyRule{AppID: "exact-l3", Protocol: "all", PortMin: 443, PortMax: 443, EnableTCPPrefL3: true}, Addresses: []netip.Addr{ip}},
		{policyRule: policyRule{AppID: "exact-ipv6", Protocol: "tcp", PortMin: 9443, PortMax: 9443}, Addresses: []netip.Addr{netip.IPv6Loopback()}},
	}
	suffix := []*DomainResource{
		{policyRule: policyRule{AppID: "suffix-tcp", Protocol: "tcp", PortMin: 443, PortMax: 443}, Addresses: []netip.Addr{ip}},
	}
	const host = "service.example"
	index := buildIPIndex(ipRules)
	domains := DomainResources{
		host: exact, ".example": suffix, "other.internal": exact,
		"fallback.internal": {{policyRule: policyRule{AppID: "fallback-domain", Protocol: "tcp", PortMin: 80, PortMax: 80}, Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.4")}}},
		"ordered.internal": {
			{policyRule: policyRule{AppID: "ordered-first", Protocol: "tcp", PortMin: 443, PortMax: 443}, Addresses: []netip.Addr{ip}},
			{policyRule: policyRule{AppID: "ordered-second", Protocol: "tcp", PortMin: 443, PortMax: 443}, Addresses: []netip.Addr{ip}},
		},
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return testDNSAnswers(ip), nil
	}}
	cases := []struct {
		name, host, network string
		port                int
		want                routeKind
		app                 string
	}{
		{"mapped IPv4", "::ffff:192.0.2.8", "tcp4", 443, routeTCP, "non-l3-first"},
		{"IP TCP tie", ip.String(), "tcp", 443, routeTCP, "non-l3-first"},
		{"IP UDP port endpoint", ip.String(), "udp", 8443, routeL3, "non-l3-first"},
		{"outside port range", ip.String(), "udp", 8444, routeDirect, ""},
		{"outside address range", "192.0.3.1", "tcp", 443, routeDirect, ""},
		{"IPv6 literal bypasses IPv4 policy", "2001:db8::1", "tcp6", 443, routeDirect, ""},
		{"domain TCP overrides IP and specificity", host, "tcp", 443, routeTCP, "suffix-tcp"},
		{"domain TCP L3 only", "other.internal", "tcp", 443, routeL3, "exact-l3"},
		{"domain UDP keeps specificity", host, "udp4", 443, routeL3, "exact-l3"},
		{"domain IPv6 rejected", host, "tcp", 9443, routeReject, ""},
		{"unmatched domain falls back to IP", "fallback.internal", "tcp", 443, routeTCP, "non-l3-first"},
		{"same-host rules keep gateway order", "ordered.internal", "tcp", 443, routeTCP, "ordered-first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stack := &capturingStack{}
			router := newRouterWithUnderlay(stack, nil, domains, index, func(context.Context, string, string) (net.Conn, error) {
				stack.lastTransport = routeDirect
				return nil, nil
			}, resolver)
			defer router.Close()
			address := net.JoinHostPort(tc.host, strconv.Itoa(tc.port))
			_, err := router.dialContext(context.Background(), tc.network, address)
			if tc.want == routeL3 {
				if !errors.Is(err, ErrUnsupportedL3Transport) || stack.lastTransport != "" {
					t.Fatalf("unsupported L3 forwarded: %v %v", stack.lastTransport, err)
				}
				return
			}
			if tc.want == routeReject {
				if err == nil || !strings.Contains(err.Error(), "requires IPv4") || stack.lastTransport != "" {
					t.Fatalf("rejection executed %s and returned %v", stack.lastTransport, err)
				}
				return
			}
			if err != nil || stack.lastTransport != tc.want {
				t.Fatalf("transport = %s, err = %v, want %s", stack.lastTransport, err, tc.want)
			}
			if tc.want == routeDirect {
				if len(stack.routes) != 0 {
					t.Fatalf("direct dial also executed VPN route: %v", stack.routes)
				}
			} else if len(stack.routes) != 1 || stack.routes[0].AppID != tc.app || !stack.ips[0].Is4() {
				t.Fatalf("VPN routes = %v, IPs = %v, want app %q with IPv4 address", stack.routes, stack.ips, tc.app)
			}
		})
	}
}

func TestDialPreservesScopedIPv6(t *testing.T) {
	const addr = "[fe80::1%test0]:443"
	var got string
	r := Router{direct: func(_ context.Context, _, address string) (net.Conn, error) { got = address; return nil, nil }}
	if _, err := r.dialContext(t.Context(), "tcp6", addr); err != nil || got != addr {
		t.Fatalf("direct dial %q: %v", got, err)
	}
}

type discardVPN struct{}

func (discardVPN) DialTCP(context.Context, netip.AddrPort, atrust.TCPRoute) (net.Conn, error) {
	return nil, nil
}

func (discardVPN) QueryDNS(context.Context, netip.Addr, atrust.L3Route, []byte) ([]byte, error) {
	return nil, nil
}

func BenchmarkRouteDial(b *testing.B) {
	ip := netip.MustParseAddr("192.0.2.1")
	rule := policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "vpn"}
	r := newRouter(discardVPN{}, nil, DomainResources{"test.example": {{policyRule: rule, Addresses: []netip.Addr{ip, netip.MustParseAddr("192.0.2.2")}}}}, buildIPIndex(IPIndex{testIPRange(ip, ip, rule)}))
	defer r.Close()
	for _, addr := range []string{"192.0.2.1:443", "test.example:443"} {
		b.Run(addr, func(b *testing.B) {
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := r.dialContext(ctx, "tcp", addr); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestRouterDenialFallbackAndUpstreamToggle(t *testing.T) {
	publicIP := netip.MustParseAddr("198.51.100.10")
	cidrStart := netip.MustParseAddr("198.51.100.0")
	cidrEnd := netip.MustParseAddr("198.51.100.255")
	adjIP := netip.MustParseAddr("198.51.101.0")

	index := buildIPIndex(IPIndex{
		testIPRange(cidrStart, cidrEnd, policyRule{AppID: "cidr-first", Protocol: "tcp", PortMin: 80, PortMax: 443}),
		testIPRange(cidrStart, cidrEnd, policyRule{AppID: "cidr-dup", Protocol: "tcp", PortMin: 80, PortMax: 443}),
	})

	var directCalls, upstreamCalls, vpnCalls int
	denyVPN := &denyOnceVPN{calls: &vpnCalls}
	r := newRouterWithUnderlay(denyVPN, nil, nil, index, func(context.Context, string, string) (net.Conn, error) {
		directCalls++
		return nil, nil
	}, nil)
	defer r.Close()

	// Explicit deny with allowDeniedFallback=true falls back to direct for public IPv4 TCP with empty host.
	_, err := r.dial(t.Context(), "tcp4", "", netip.AddrPortFrom(publicIP, 443), true)
	if err != nil || vpnCalls != 1 || directCalls != 1 {
		t.Fatalf("fallback on deny: err=%v vpn=%d direct=%d, want nil, 1, 1", err, vpnCalls, directCalls)
	}

	// Explicit deny with allowDeniedFallback=false does NOT fall back.
	vpnCalls, directCalls = 0, 0
	_, err = r.dial(t.Context(), "tcp4", "", netip.AddrPortFrom(publicIP, 443), false)
	if !errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) || vpnCalls != 1 || directCalls != 0 {
		t.Fatalf("no-fallback on deny: err=%v vpn=%d direct=%d", err, vpnCalls, directCalls)
	}

	// Adjacent address and port outside CIDR range bypass VPN directly.
	for _, dst := range []netip.AddrPort{
		netip.AddrPortFrom(adjIP, 443),
		netip.AddrPortFrom(cidrStart, 79),
		netip.AddrPortFrom(cidrEnd, 444),
	} {
		vpnCalls, directCalls = 0, 0
		if _, err := r.dial(t.Context(), "tcp4", "", dst, false); err != nil || vpnCalls != 0 || directCalls != 1 {
			t.Fatalf("%s: err=%v vpn=%d direct=%d, want direct only", dst, err, vpnCalls, directCalls)
		}
	}

	// Upstream proxy intercepts unmatched non-campus TCP hostnames directly.
	r.upstream = func(context.Context, string, string) (net.Conn, error) {
		upstreamCalls++
		return nil, nil
	}
	vpnCalls, directCalls, upstreamCalls = 0, 0, 0
	if _, err := r.dialContext(t.Context(), "tcp", "ordinary.example.org:443"); err != nil || upstreamCalls != 1 || vpnCalls != 0 || directCalls != 0 {
		t.Fatalf("upstream host: err=%v upstream=%d vpn=%d direct=%d", err, upstreamCalls, vpnCalls, directCalls)
	}
}

type denyOnceVPN struct{ calls *int }

func (d *denyOnceVPN) DialTCP(context.Context, netip.AddrPort, atrust.TCPRoute) (net.Conn, error) {
	*d.calls++
	return nil, atrust.ErrTCPTunnelConnectionNotAllowed
}

func (d *denyOnceVPN) QueryDNS(context.Context, netip.Addr, atrust.L3Route, []byte) ([]byte, error) {
	return nil, errors.New("unexpected DNS")
}
