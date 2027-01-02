// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"github.com/Unique-Lab/hust-connect/internal/tun"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	remoteDNSTCPFallbackDelay = 300 * time.Millisecond
	gatewayDNSFailoverDelay   = 2 * time.Second
	gatewayDNSCacheTTL        = time.Minute
)

var (
	campusDNSSuffixes = []string{"hust.edu.cn", "tjmu.edu.cn"}
	campusDNSServers  = []string{"202.114.0.131", "202.114.0.242"}
)

type lookupIPFunc func(context.Context, string) ([]netip.Addr, error)

func lookupIPWithTCPFallback(ctx context.Context, host string, udpLookup, tcpLookup lookupIPFunc, fallbackDelay time.Duration) ([]netip.Addr, bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		ips []netip.Addr
		err error
		udp bool
	}
	results := make(chan result, 2)
	lookup := func(fn lookupIPFunc, udp bool) {
		ips, err := fn(ctx, host)
		results <- result{ips, err, udp}
	}
	go lookup(udpLookup, true)
	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()
	var first result
	select {
	case first = <-results:
		if first.err == nil {
			return first.ips, false, nil
		}
	case <-timer.C:
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	go lookup(tcpLookup, false)
	for {
		select {
		case next := <-results:
			if next.err == nil {
				return next.ips, first.udp, nil
			}
			if first.err != nil {
				return nil, true, errors.Join(first.err, next.err)
			}
			first = next
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// Both transports return wire messages. Only accept records for the
// requested name or its CNAME chain, never unrelated A records.
func lookupA(exchange func(context.Context, []byte) ([]byte, error)) lookupIPFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		name, err := dnsmessage.NewName(host)
		if err != nil {
			return nil, err
		}
		var id [2]byte
		rand.Read(id[:])
		q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
		wire, err := msg.Pack()
		if err != nil {
			return nil, err
		}
		data, err := exchange(ctx, wire)
		if err != nil {
			return nil, err
		}
		var m dnsmessage.Message
		if m.Unpack(data) != nil || !m.Response || m.ID != msg.ID || m.OpCode != 0 || m.Truncated || len(m.Questions) != 1 || m.Questions[0] != q {
			return nil, errors.New("invalid DNS reply")
		}
		if m.RCode == dnsmessage.RCodeSuccess {
			for depth := 0; ; depth++ {
				if depth > 16 {
					return nil, errors.New("invalid DNS alias chain")
				}
				var ips []netip.Addr
				next := ""
				for _, rr := range m.Answers {
					if rr.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(rr.Header.Name.String(), host) {
						continue
					}
					switch body := rr.Body.(type) {
					case *dnsmessage.AResource:
						ips = append(ips, netip.AddrFrom4(body.A))
					case *dnsmessage.CNAMEResource:
						next = body.CNAME.String()
					}
				}
				if len(ips) > 0 {
					return ips, nil
				}
				if next == "" {
					break
				}
				host = next
			}
		} else if m.RCode != dnsmessage.RCodeNameError {
			return nil, errors.New(m.RCode.String())
		}
		return nil, &dnsutil.DNSNegative{Code: m.RCode, Err: &net.DNSError{Name: host, IsNotFound: true, Err: "no such host"}}
	}
}

func gatewayLookup(dial func(context.Context, string) (net.Conn, error)) lookupIPFunc {
	return lookupA(func(ctx context.Context, q []byte) ([]byte, error) {
		return tun.ExchangeDNS(ctx, func(ctx context.Context) (net.Conn, error) { return dial(ctx, "tcp") }, q, false)
	})
}

type gatewayDNS struct {
	server   string
	udp, tcp lookupIPFunc
}

func (g *gatewayDNS) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if g.udp == nil && g.tcp == nil {
		return nil, fmt.Errorf("no VPN authorization for %s:53/udp or %s:53/tcp: %w", g.server, g.server, atrust.ErrResourceNotFound)
	}
	if g.tcp == nil {
		return g.udp(ctx, host)
	}
	if g.udp == nil {
		return g.tcp(ctx, host)
	}
	ips, _, err := lookupIPWithTCPFallback(ctx, host, g.udp, g.tcp, remoteDNSTCPFallbackDelay)
	return ips, err
}

func newSessionRouter(stack vpnDialer, snapshot policySnapshot, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	router := &Router{stack: stack, policy: snapshot, direct: dial, system: resolver}
	router.gateways = router.newGatewayDNS(snapshot.dnsServers...)
	router.campusDNS = router.newGatewayDNS(campusDNSServers...)
	return router
}

func (r *Router) newGatewayDNS(servers ...string) []gatewayDNS {
	gateways := make([]gatewayDNS, 0, len(servers))
	for _, server := range servers {
		ip := resourceIP(server)
		if !ip.Is4() {
			continue
		}
		gateways = append(gateways, gatewayDNS{server: server})
		dns := &gateways[len(gateways)-1]
		udp, udpAllowed := r.policy.ip.MatchTunnel(ip, "udp", 53)
		tcp, tcpAllowed := r.policy.ip.MatchTunnel(ip, "tcp", 53)

		address := netip.AddrPortFrom(ip, 53)
		if udpAllowed && r.stack != nil {
			route := atrust.L3Route{AppID: udp.AppID, NodeGroupID: udp.NodeGroupID}
			dns.udp = lookupA(func(ctx context.Context, q []byte) ([]byte, error) { return r.stack.QueryDNS(ctx, ip, route, q) })
		}
		if tcpAllowed {
			dns.tcp = gatewayLookup(func(ctx context.Context, _ string) (net.Conn, error) {
				return r.dispatch(ctx, tcp.vpnDecision("tcp"), "tcp", address)
			})
		}
	}
	return gateways
}
