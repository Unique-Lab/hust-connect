// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"golang.org/x/net/dns/dnsmessage"
)

type dnsTestStack struct {
	mu          sync.Mutex
	routes      []atrust.TCPRoute
	noRecords   bool
	unreachable string
}

func (s *dnsTestStack) dial(ctx context.Context, ip netip.Addr, port int, route atrust.TCPRoute) (net.Conn, error) {
	s.mu.Lock()
	s.routes = append(s.routes, route)
	s.mu.Unlock()
	if port != 53 || route.AppID != ip.String() {
		return nil, errors.New("wrong gateway DNS route")
	}
	if ip.String() == s.unreachable {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if s.noRecords {
		return testDNSAnswers(), nil
	}
	return testDNSAnswers(netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")), nil
}

func (s *dnsTestStack) DialTCP(ctx context.Context, dest netip.AddrPort, route atrust.TCPRoute) (net.Conn, error) {
	return s.dial(ctx, dest.Addr(), int(dest.Port()), route)
}

func (s *dnsTestStack) QueryDNS(ctx context.Context, ip netip.Addr, route atrust.L3Route, query []byte) ([]byte, error) {
	conn, err := s.dial(ctx, ip, 53, atrust.TCPRoute{AppID: route.AppID, NodeGroupID: route.NodeGroupID})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	var frame [2]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(frame[:]))
	_, err = io.ReadFull(conn, resp)
	return resp, err
}

func TestGatewayDNSFailoverAndCachedAddressSet(t *testing.T) {
	stack := &dnsTestStack{unreachable: "192.0.2.53"}
	servers := []string{"192.0.2.53", "192.0.2.54"}
	var ipRules IPIndex
	for _, server := range servers {
		ipRules = append(ipRules, dnsResource(server, "all"))
	}
	r := newRouter(stack, servers, DomainResources{"resource.example": {{policyRule: policyRule{AppID: "vpn", Protocol: "tcp", PortMin: 443, PortMax: 443}}}}, buildIPIndex(ipRules))
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), gatewayDNSFailoverDelay+2*time.Second)
	defer cancel()
	for range 2 {
		ips, route, err := r.resolve(ctx, "resource.example", "tcp", 443)
		if err != nil || route.AppID != "vpn" || len(ips) != 2 || ips[0] != netip.MustParseAddr("192.0.2.7") || ips[1] != netip.MustParseAddr("192.0.2.8") {
			t.Fatalf("result = %v, %+v, %v", ips, route, err)
		}
	}
	stack.mu.Lock()
	defer stack.mu.Unlock()
	var first, second int
	for _, r := range stack.routes {
		if r.AppID == servers[0] {
			first++
		} else if r.AppID == servers[1] {
			second++
		}
	}
	if first < 1 || second != 1 {
		t.Fatalf("DNS dials on each gateway = %d, %d", first, second)
	}
}

func TestSplitDNSSelection(t *testing.T) {
	for _, tc := range []struct {
		host, server, app, wantIP string
	}{
		{"HUST.EDU.CN.", "202.114.0.131", "", "192.0.2.7"},
		{"bar.tjmu.edu.cn", "202.114.0.131", "", "192.0.2.7"},
		{"tjmu.edu.cn", "202.114.0.131", "", "192.0.2.7"},
		{"faketjmu.edu.cn", "", "", "192.0.2.7"},
		{"gcxl.hust.edu.cn", "202.114.0.131", "", "192.0.2.7"},
		{"dynamic.hust.edu.cn", "202.114.0.131", "domain", "192.0.2.7"},
		{"static.hust.edu.cn", "", "domain", "192.0.2.10"},
		{"site.example", "192.0.2.53", "domain", "192.0.2.7"},
		{"hust.edu.cn.example.org", "", "", "192.0.2.7"},
		{"fakehust.edu.cn", "", "", "192.0.2.7"},
		{"example.com", "", "", "192.0.2.7"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			stack, system := &dnsTestStack{}, &dnsTestStack{}
			base := policyRule{AppID: "domain", Protocol: "tcp", PortMin: 80, PortMax: 80}
			resources := DomainResources{
				"dynamic.hust.edu.cn": {{policyRule: base}},
				"static.hust.edu.cn":  {{policyRule: base, Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}},
				"site.example":        {{policyRule: base}},
			}
			router := newRouter(stack, []string{"192.0.2.53"}, resources, buildIPIndex(IPIndex{
				dnsResource("202.114.0.131", "udp"), dnsResource("192.0.2.53", "udp"),
			}))
			defer router.Close()
			router.system = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return system.dial(ctx, netip.MustParseAddr("192.0.2.1"), 53, atrust.TCPRoute{AppID: "192.0.2.1"})
			}}
			ips, route, err := router.resolve(context.Background(), dnsutil.NormalizeHostname(tc.host), "tcp", 80)
			if err != nil || len(ips) == 0 || ips[0] != netip.MustParseAddr(tc.wantIP) ||
				(tc.app == "" && route != nil) || (tc.app != "" && (route == nil || route.AppID != tc.app)) {
				t.Fatalf("result = %v, %+v, %v", ips, route, err)
			}
			stack.mu.Lock()
			defer stack.mu.Unlock()
			if tc.server == "" && len(stack.routes) != 0 ||
				tc.server != "" && (len(stack.routes) != 1 || stack.routes[0].AppID != tc.server) {
				t.Fatalf("VPN DNS dials = %+v, want %q", stack.routes, tc.server)
			}
			system.mu.Lock()
			defer system.mu.Unlock()
			if got, want := len(system.routes) != 0, tc.app == "" && tc.server == ""; got != want {
				t.Fatalf("system DNS used = %v, want %v", got, want)
			}
		})
	}
}

func TestCampusDNSFailoverToAuthorizedTCP(t *testing.T) {
	stack := &dnsTestStack{unreachable: "202.114.0.131"}
	router := newRouter(stack, nil, nil, buildIPIndex(IPIndex{
		dnsResource("202.114.0.131", "udp"), dnsResource("202.114.0.242", "tcp"),
	}))
	defer router.Close()
	ctx, cancel := context.WithTimeout(context.Background(), gatewayDNSFailoverDelay+2*time.Second)
	defer cancel()
	ips, route, err := router.resolve(ctx, "test.hust.edu.cn", "tcp", 80)
	if err != nil || route != nil || len(ips) == 0 || ips[0] != netip.MustParseAddr("192.0.2.7") {
		t.Fatalf("result = %v, %+v, %v", ips, route, err)
	}
	stack.mu.Lock()
	defer stack.mu.Unlock()
	if len(stack.routes) < 2 || stack.routes[0].AppID != "202.114.0.131" ||
		!slices.ContainsFunc(stack.routes[1:], func(route atrust.TCPRoute) bool { return route.AppID == "202.114.0.242" }) {
		t.Fatalf("DNS dials = %+v", stack.routes)
	}
}

func TestCampusDNSFailureDoesNotFallBack(t *testing.T) {
	for _, tc := range []struct {
		name      string
		resources IPIndex
		want      string
	}{
		{"unauthorized", nil, "no VPN authorization for 202.114.0.131:53/udp or 202.114.0.131:53/tcp"},
		{"no records", IPIndex{dnsResource("202.114.0.131", "udp")}, "no such host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := newRouter(&dnsTestStack{noRecords: true}, nil, nil, buildIPIndex(tc.resources))
			defer router.Close()
			router.system = nil
			ips, route, err := router.resolve(context.Background(), "missing.hust.edu.cn", "tcp", 80)
			if len(ips) != 0 || route != nil || err == nil || !strings.Contains(err.Error(), tc.want) ||
				!strings.Contains(err.Error(), "202.114.0.242:53") {
				t.Fatalf("result = %v, %+v, %v", ips, route, err)
			}
		})
	}
}

func TestLookupTUNHostRejectsMultipleTrailingDots(t *testing.T) {
	stack, system := &dnsTestStack{}, &dnsTestStack{}
	router := newRouter(stack, nil, nil, buildIPIndex(nil))
	defer router.Close()
	router.system = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return system.dial(ctx, netip.MustParseAddr("192.0.2.1"), 53, atrust.TCPRoute{AppID: "192.0.2.1"})
	}}
	if ips, _, err := router.LookupTUNHost(context.Background(), "example.com.."); err == nil || len(ips) != 0 {
		t.Fatalf("result = %v, %v; want error", ips, err)
	}
	system.mu.Lock()
	defer system.mu.Unlock()
	if len(system.routes) != 0 {
		t.Fatalf("system DNS used = %+v", system.routes)
	}
}

func dnsResource(server, protocol string) indexedResource {
	ip := netip.MustParseAddr(server)
	return testIPRange(ip, ip, policyRule{AppID: server, Protocol: protocol, PortMin: 53, PortMax: 53})
}

func TestWireLookupMatchesQuestionAndAlias(t *testing.T) {
	for _, wrong := range []bool{false, true} {
		lookup := lookupA(func(_ context.Context, b []byte) ([]byte, error) {
			var m dnsmessage.Message
			if err := m.Unpack(b); err != nil {
				return nil, err
			}
			m.Response = true
			alias := dnsmessage.MustNewName("alias.example.")
			other := dnsmessage.MustNewName("other.example.")
			m.Answers = []dnsmessage.Resource{
				{Header: dnsmessage.ResourceHeader{Name: other, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}},
				{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
				{Header: dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 8}}},
			}
			if wrong {
				m.Questions[0].Name = other
			}
			return m.Pack()
		})
		ips, err := lookup(t.Context(), "host.example.")
		if wrong {
			if err == nil || dnsutil.IsNegativeAnswer(err) {
				t.Fatal("accepted mismatched question")
			}
		} else if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.8" {
			t.Fatalf("%v %v", ips, err)
		}
	}
}

func (r *Router) resolve(ctx context.Context, host, network string, port int) ([]netip.Addr, *DomainResource, error) {
	rule := r.policy.domain.SelectTunnel(host, network, port)
	ips, err := r.resolveHost(ctx, host, rule, false)
	return ips, rule, err
}

func TestGatewayDNSConfigAndFailureModes(t *testing.T) {
	staticIP := netip.MustParseAddr("192.0.2.77")
	externalIP := netip.MustParseAddr("198.51.100.88")
	baseRule := policyRule{AppID: "domain", Protocol: "tcp", PortMin: 443, PortMax: 443}
	domains := DomainResources{
		"dyn.example":    {{policyRule: baseRule}},
		"static.example": {{policyRule: baseRule, Addresses: []netip.Addr{staticIP}}},
	}

	t.Run("empty config fails cleanly without affecting static or external", func(t *testing.T) {
		r := newRouterWithUnderlay(&dnsTestStack{}, nil, domains, nil, nil, &net.Resolver{
			PreferGo: true,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				return testDNSAnswers(externalIP), nil
			},
		})
		defer r.Close()

		if ips, _, err := r.resolve(t.Context(), "dyn.example", "tcp", 443); err == nil || len(ips) != 0 || !strings.Contains(err.Error(), "no gateway DNS server configured") {
			t.Fatalf("empty config dyn.example = (%v, %v), want no gateway DNS server configured", ips, err)
		}
		if dnsutil.IsNegativeAnswer(nil) {
			t.Fatal("unexpected negative")
		}
		if ips, _, err := r.resolve(t.Context(), "static.example", "tcp", 443); err != nil || len(ips) != 1 || ips[0] != staticIP {
			t.Fatalf("static.example = (%v, %v), want %s", ips, err, staticIP)
		}
		if ips, _, err := r.resolve(t.Context(), "public.example.org", "tcp", 443); err != nil || len(ips) != 1 || ips[0] != externalIP {
			t.Fatalf("public.example.org = (%v, %v), want %s", ips, err, externalIP)
		}
	})

	t.Run("all unauthorized distinguishes ErrResourceNotFound and never dials", func(t *testing.T) {
		stack := &dnsTestStack{}
		servers := []string{"192.0.2.53", "192.0.2.54"}
		r := newRouter(stack, servers, domains, buildIPIndex(nil))
		defer r.Close()

		_, _, err := r.resolve(t.Context(), "dyn.example", "tcp", 443)
		if !errors.Is(err, atrust.ErrResourceNotFound) || dnsutil.IsNegativeAnswer(err) {
			t.Fatalf("err = %v, want ErrResourceNotFound (non-negative)", err)
		}
		if !strings.Contains(err.Error(), "192.0.2.53:53") || !strings.Contains(err.Error(), "192.0.2.54:53") {
			t.Fatalf("err missing server details: %v", err)
		}
		stack.mu.Lock()
		defer stack.mu.Unlock()
		if len(stack.routes) != 0 {
			t.Fatalf("unauthorized DNS dialed %d times: %+v", len(stack.routes), stack.routes)
		}
	})

	t.Run("udp truncated without tcp auth fails non-negatively without tcp dial", func(t *testing.T) {
		var tcpDials, udpQueries int
		lookup := lookupA(func(_ context.Context, q []byte) ([]byte, error) {
			udpQueries++
			var m dnsmessage.Message
			if err := m.Unpack(q); err != nil {
				return nil, err
			}
			m.Response = true
			m.Truncated = true
			return m.Pack()
		})
		r := newRouter(nil, nil, domains, buildIPIndex(nil))
		defer r.Close()
		r.gateways = []gatewayDNS{{server: "192.0.2.53", udp: lookup, tcp: nil}}

		_, _, err := r.resolve(t.Context(), "dyn.example", "tcp", 443)
		if err == nil || dnsutil.IsNegativeAnswer(err) || !strings.Contains(err.Error(), "invalid DNS reply") {
			t.Fatalf("truncated reply err = %v, want non-negative invalid DNS reply", err)
		}
		if tcpDials != 0 || udpQueries != 1 {
			t.Fatalf("tcpDials=%d udpQueries=%d, want 0 and 1", tcpDials, udpQueries)
		}
		// Must not be negatively cached.
		if _, exists := r.resolutions["dyn.example"]; exists {
			t.Fatal("truncated reply error was cached")
		}
	})
}
