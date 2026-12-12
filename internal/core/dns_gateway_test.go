// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type dnsTestStack struct {
	mu          sync.Mutex
	routes      []Route
	noRecords   bool
	unreachable string
}

func (s *dnsTestStack) dial(ctx context.Context, ip net.IP, port int, route Route) (net.Conn, error) {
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
	conn, server := net.Pipe()
	go func() {
		defer server.Close()
		// A stream connection uses DNS-over-TCP framing even for the UDP lookup.
		var size [2]byte
		if _, err := io.ReadFull(server, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(server, query); err != nil {
			return
		}
		if len(query) < 17 {
			return
		}
		end := 12
		for end < len(query) && query[end] != 0 {
			end += 1 + int(query[end])
		}
		end += 5
		if end > len(query) {
			return
		}
		reply := append([]byte(nil), query[:end]...)
		reply[2], reply[3] = 0x81, 0x80
		binary.BigEndian.PutUint16(reply[10:12], 0)
		if !s.noRecords {
			binary.BigEndian.PutUint16(reply[6:8], 2)
			for _, last := range []byte{7, 8} {
				reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last)
			}
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
		_, _ = server.Write(append(size[:], reply...))
	}()
	return conn, nil
}
func (s *dnsTestStack) DialUDP(ctx context.Context, a *net.UDPAddr, r Route) (net.Conn, error) {
	return s.dial(ctx, a.IP, a.Port, r)
}
func (s *dnsTestStack) DialL3TCP(ctx context.Context, a *net.TCPAddr, r Route) (net.Conn, error) {
	return s.dial(ctx, a.IP, a.Port, r)
}

func (s *dnsTestStack) DialTCPTunnel(ctx context.Context, a *net.TCPAddr, r Route) (net.Conn, error) {
	return s.dial(ctx, a.IP, a.Port, r)
}

func TestGatewayDNSFailoverAndCachedAddressSet(t *testing.T) {
	stack := &dnsTestStack{unreachable: "192.0.2.53"}
	servers := []string{"192.0.2.53", "192.0.2.54"}
	var ipRules []IPResource
	for _, server := range servers {
		ip := net.ParseIP(server)
		ipRules = append(ipRules, IPResource{AppID: server, IPMin: ip, IPMax: ip, Protocol: "all", PortMin: 53, PortMax: 53})
	}
	r := newRouter(stack, servers, DomainResources{"resource.example": {{AppID: "vpn", Protocol: "tcp", PortMin: 443, PortMax: 443}}}, NewIPIndex(ipRules))
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), gatewayDNSFailoverDelay+2*time.Second)
	defer cancel()
	for range 2 {
		ips, route, err := r.resolve(ctx, "resource.example", "tcp", 443)
		if err != nil || route.AppID != "vpn" || len(ips) != 2 || !ips[0].Equal(net.ParseIP("192.0.2.7")) || !ips[1].Equal(net.ParseIP("192.0.2.8")) {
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
			dynamic := DomainResource{AppID: "domain", Protocol: "tcp", PortMin: 80, PortMax: 80}
			static := dynamic
			static.Addresses = []net.IP{net.ParseIP("192.0.2.10")}
			resources := DomainResources{
				"dynamic.hust.edu.cn": {dynamic},
				"static.hust.edu.cn":  {static},
				"site.example":        {dynamic},
			}
			router := newRouter(stack, []string{"192.0.2.53"}, resources, NewIPIndex([]IPResource{
				dnsResource("202.114.0.131", "udp"), dnsResource("192.0.2.53", "udp"),
			}))
			defer router.Close()
			router.system = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return system.dial(ctx, net.ParseIP("192.0.2.1"), 53, Route{AppID: "192.0.2.1"})
			}}
			ips, route, err := router.resolve(context.Background(), tc.host, "tcp", 80)
			if err != nil || !firstOrNil(ips).Equal(net.ParseIP(tc.wantIP)) ||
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
	router := newRouter(stack, nil, nil, NewIPIndex([]IPResource{
		dnsResource("202.114.0.131", "udp"), dnsResource("202.114.0.242", "tcp"),
	}))
	defer router.Close()
	ctx, cancel := context.WithTimeout(context.Background(), gatewayDNSFailoverDelay+2*time.Second)
	defer cancel()
	ips, route, err := router.resolve(ctx, "test.hust.edu.cn", "tcp", 80)
	if err != nil || route != nil || !firstOrNil(ips).Equal(net.ParseIP("192.0.2.7")) {
		t.Fatalf("result = %v, %+v, %v", ips, route, err)
	}
	stack.mu.Lock()
	defer stack.mu.Unlock()
	if len(stack.routes) < 2 || stack.routes[0].AppID != "202.114.0.131" ||
		!slices.ContainsFunc(stack.routes[1:], func(route Route) bool { return route.AppID == "202.114.0.242" }) {
		t.Fatalf("DNS dials = %+v", stack.routes)
	}
}

func TestCampusDNSFailureDoesNotFallBack(t *testing.T) {
	for _, tc := range []struct {
		name      string
		resources []IPResource
		want      string
	}{
		{"unauthorized", nil, "no VPN authorization for 202.114.0.131:53/udp or 202.114.0.131:53/tcp"},
		{"no records", []IPResource{dnsResource("202.114.0.131", "udp")}, "no such host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := newRouter(&dnsTestStack{noRecords: true}, nil, nil, NewIPIndex(tc.resources))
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

func dnsResource(server, protocol string) IPResource {
	ip := net.ParseIP(server)
	return IPResource{AppID: server, IPMin: ip, IPMax: ip, Protocol: protocol, PortMin: 53, PortMax: 53}
}
