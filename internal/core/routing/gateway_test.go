// SPDX-License-Identifier: AGPL-3.0-only

package routing

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type dnsTestStack struct {
	mu     sync.Mutex
	routes []policy.Route
}

func (s *dnsTestStack) dial(ctx context.Context, ip net.IP, port int, route policy.Route) (net.Conn, error) {
	s.mu.Lock()
	s.routes = append(s.routes, route)
	s.mu.Unlock()
	if port != 53 || route.AppID != ip.String() {
		return nil, errors.New("wrong gateway DNS route")
	}
	if ip.Equal(net.ParseIP("192.0.2.53")) {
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
		binary.BigEndian.PutUint16(reply[6:8], 2)
		binary.BigEndian.PutUint16(reply[10:12], 0)
		for _, last := range []byte{7, 8} {
			reply = append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last)
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
		_, _ = server.Write(append(size[:], reply...))
	}()
	return conn, nil
}
func (s *dnsTestStack) DialUDP(ctx context.Context, a *net.UDPAddr, r policy.Route) (net.Conn, error) {
	return s.dial(ctx, a.IP, a.Port, r)
}
func (s *dnsTestStack) DialTCP(ctx context.Context, a *net.TCPAddr, r policy.Route) (net.Conn, error) {
	return s.dial(ctx, a.IP, a.Port, r)
}

func TestGatewayDNSFailoverAndCachedAddressSet(t *testing.T) {
	stack := &dnsTestStack{}
	servers := []string{"192.0.2.53", "192.0.2.54"}
	var ipRules []policy.IPResource
	for _, server := range servers {
		ip := net.ParseIP(server)
		ipRules = append(ipRules, policy.IPResource{AppID: server, IPMin: ip, IPMax: ip, Protocol: "all", PortMin: 53, PortMax: 53})
	}
	r := New(stack, servers, policy.DomainResources{"resource.example": {{AppID: "vpn", Protocol: "tcp", PortMin: 443, PortMax: 443}}}, policy.NewIPIndex(ipRules))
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
