// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestDispatcherMatchesLegacyRouting(t *testing.T) {
	ip := net.ParseIP("192.0.2.8")
	ipRules := []IPResource{
		{AppID: "l3-first", Protocol: "tcp", PortMin: 443, PortMax: 443, IPMin: ip, IPMax: ip, EnableTCPPrefL3: true},
		{AppID: "non-l3-first", Protocol: "all", PortMin: 443, PortMax: 8443, IPMin: net.ParseIP("192.0.2.0"), IPMax: net.ParseIP("192.0.2.255")},
		{AppID: "non-l3-last", Protocol: "tcp", PortMin: 443, PortMax: 443, IPMin: ip, IPMax: ip},
	}
	exact := []DomainResource{
		{AppID: "exact-l3", Protocol: "all", PortMin: 443, PortMax: 443, Addresses: []net.IP{ip}, EnableTCPPrefL3: true},
		{AppID: "exact-ipv6", Protocol: "tcp", PortMin: 9443, PortMax: 9443, Addresses: []net.IP{net.IPv6loopback}},
	}
	suffix := []DomainResource{
		{AppID: "suffix-tcp", Protocol: "tcp", PortMin: 443, PortMax: 443, Addresses: []net.IP{ip}},
	}
	const host = "service.example"
	domains := DomainResources{host: exact, "*.example": suffix, "other.internal": exact}
	cases := []struct {
		name, host, network string
		port                int
	}{
		{name: "IP TCP tie", host: ip.String(), network: "tcp", port: 443},
		{name: "IP UDP eligible port endpoint", host: ip.String(), network: "udp", port: 8443},
		{name: "IP outside port range", host: ip.String(), network: "udp", port: 8444},
		{name: "IP outside address range", host: "192.0.3.1", network: "tcp", port: 443},
		{name: "domain TCP overrides IP and specificity", host: host, network: "tcp", port: 443},
		{name: "domain TCP L3 only", host: "other.internal", network: "tcp", port: 443},
		{name: "domain UDP keeps specificity", host: host, network: "udp4", port: 443},
		{name: "domain IPv6 rejected", host: host, network: "tcp", port: 9443},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protocol := strings.TrimRight(tc.network, "46")
			// The old domain matcher supplied both suffix entries in specificity order.
			var candidates []DomainResource
			if tc.host == host {
				candidates = append(append([]DomainResource{}, exact...), suffix...)
			} else if tc.host == "other.internal" {
				candidates = exact
			}
			want, wantApp := legacyRoutingOracle(tc.host, protocol, tc.port, ipRules, candidates)

			stack := &capturingStack{}
			router := newRouterWithUnderlay(stack, nil, domains, NewIPIndex(ipRules), func(context.Context, string, string) (net.Conn, error) {
				stack.lastTransport = routeDirect
				return nil, nil
			}, nil)
			defer router.Close()
			address := net.JoinHostPort(tc.host, strconv.Itoa(tc.port))
			_, err := router.dialContext(context.Background(), tc.network, address, false)
			if want == routeReject {
				if err == nil || !strings.Contains(err.Error(), "requires IPv4") || stack.lastTransport != "" {
					t.Fatalf("rejection executed %s and returned %v", stack.lastTransport, err)
				}
				return
			}
			if err != nil || stack.lastTransport != want {
				t.Fatalf("transport = %s, err = %v, want %s", stack.lastTransport, err, want)
			}
			if want == routeDirect {
				if len(stack.routes) != 0 {
					t.Fatalf("direct dial also executed VPN route: %v", stack.routes)
				}
			} else if len(stack.routes) != 1 || stack.routes[0].AppID != wantApp || len(stack.ips[0]) != net.IPv4len {
				t.Fatalf("VPN routes = %v, IPs = %v, want app %q with IPv4 address", stack.routes, stack.ips, wantApp)
			}
		})
	}
}

// legacyRoutingOracle models the previous two-pass TCP matchers and stack dispatch.
func legacyRoutingOracle(host, network string, port int, ips []IPResource, domains []DomainResource) (routeKind, string) {
	for _, tcpOnly := range []bool{network == "tcp", false} {
		for _, rule := range domains {
			if (rule.Protocol == network || rule.Protocol == "all") && rule.PortMin <= port && port <= rule.PortMax && (!tcpOnly || !rule.EnableTCPPrefL3) {
				if rule.Addresses[0].To4() == nil {
					return routeReject, rule.AppID
				}
				if network == "tcp" && !rule.EnableTCPPrefL3 {
					return routeTCP, rule.AppID
				}
				return routeL3, rule.AppID
			}
		}
		if !tcpOnly {
			break
		}
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return routeDirect, ""
	}
	for _, tcpOnly := range []bool{network == "tcp", false} {
		for _, rule := range ips {
			if bytes.Compare(rule.IPMin.To4(), ip) <= 0 && bytes.Compare(ip, rule.IPMax.To4()) <= 0 &&
				(rule.Protocol == network || rule.Protocol == "all") && rule.PortMin <= port && port <= rule.PortMax && (!tcpOnly || !rule.EnableTCPPrefL3) {
				if network == "tcp" && !rule.EnableTCPPrefL3 {
					return routeTCP, rule.AppID
				}
				return routeL3, rule.AppID
			}
		}
		if !tcpOnly {
			break
		}
	}
	return routeDirect, ""
}
