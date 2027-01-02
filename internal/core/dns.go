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

type dnsAnswer struct {
	ips []netip.Addr
	ttl time.Duration
}

type lookupIPFunc func(context.Context, string) ([]netip.Addr, error)
type lookupAnswerFunc func(context.Context, string) (dnsAnswer, error)

func wrapLookupIP(fn lookupIPFunc) lookupAnswerFunc {
	if fn == nil {
		return nil
	}
	return func(ctx context.Context, host string) (dnsAnswer, error) {
		ips, err := fn(ctx, host)
		return dnsAnswer{ips: ips, ttl: gatewayDNSCacheTTL}, err
	}
}

func lookupAnswerWithTCPFallback(ctx context.Context, host string, udpLookup, tcpLookup lookupAnswerFunc, fallbackDelay time.Duration) (dnsAnswer, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		ans dnsAnswer
		err error
	}
	results := make(chan result, 2)
	lookup := func(fn lookupAnswerFunc) {
		ans, err := fn(ctx, host)
		results <- result{ans, err}
	}
	go lookup(udpLookup)
	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()
	var first result
	select {
	case first = <-results:
		if first.err == nil {
			return first.ans, nil
		}
	case <-timer.C:
	case <-ctx.Done():
		return dnsAnswer{}, ctx.Err()
	}
	go lookup(tcpLookup)
	for {
		select {
		case next := <-results:
			if next.err == nil {
				return next.ans, nil
			}
			if first.err != nil {
				return dnsAnswer{}, errors.Join(first.err, next.err)
			}
			first = next
		case <-ctx.Done():
			return dnsAnswer{}, ctx.Err()
		}
	}
}

func lookupIPWithTCPFallback(ctx context.Context, host string, udpLookup, tcpLookup lookupIPFunc, fallbackDelay time.Duration) ([]netip.Addr, error) {
	ans, err := lookupAnswerWithTCPFallback(ctx, host, wrapLookupIP(udpLookup), wrapLookupIP(tcpLookup), fallbackDelay)
	return ans.ips, err
}

// Both transports return wire messages. Only accept records for the
// requested name or its CNAME chain, never unrelated A records.
func lookupA(exchange func(context.Context, []byte) ([]byte, error)) lookupIPFunc {
	fn := lookupAWithTTL(exchange)
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		ans, err := fn(ctx, host)
		return ans.ips, err
	}
}

func lookupAWithTTL(exchange func(context.Context, []byte) ([]byte, error)) lookupAnswerFunc {
	return func(ctx context.Context, host string) (dnsAnswer, error) {
		name, err := dnsmessage.NewName(host)
		if err != nil {
			return dnsAnswer{}, err
		}
		var id [2]byte
		rand.Read(id[:])
		q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
		wire, err := msg.Pack()
		if err != nil {
			return dnsAnswer{}, err
		}
		data, err := exchange(ctx, wire)
		if err != nil {
			return dnsAnswer{}, err
		}
		var m dnsmessage.Message
		if m.Unpack(data) != nil || !m.Response || m.ID != msg.ID || m.OpCode != 0 || m.Truncated || len(m.Questions) != 1 || m.Questions[0] != q {
			return dnsAnswer{}, errors.New("invalid DNS reply")
		}
		if m.RCode == dnsmessage.RCodeSuccess {
			minTTL := gatewayDNSCacheTTL
			for depth := 0; ; depth++ {
				if depth > 16 {
					return dnsAnswer{}, errors.New("invalid DNS alias chain")
				}
				var ips []netip.Addr
				next := ""
				var nextTTL uint32
				for _, rr := range m.Answers {
					if rr.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(rr.Header.Name.String(), host) {
						continue
					}
					switch body := rr.Body.(type) {
					case *dnsmessage.AResource:
						ips = append(ips, netip.AddrFrom4(body.A))
						minTTL = min(minTTL, time.Duration(rr.Header.TTL)*time.Second)
					case *dnsmessage.CNAMEResource:
						next = body.CNAME.String()
						nextTTL = rr.Header.TTL
					}
				}
				if len(ips) > 0 {
					return dnsAnswer{ips: ips, ttl: minTTL}, nil
				}
				if next == "" {
					break
				}
				minTTL = min(minTTL, time.Duration(nextTTL)*time.Second)
				host = next
			}
		} else if m.RCode != dnsmessage.RCodeNameError {
			return dnsAnswer{}, errors.New(m.RCode.String())
		}
		return dnsAnswer{}, &dnsutil.DNSNegative{Code: m.RCode, Err: &net.DNSError{Name: host, IsNotFound: true, Err: "no such host"}}
	}
}

func gatewayLookup(dial func(context.Context) (net.Conn, error)) lookupIPFunc {
	return lookupA(func(ctx context.Context, q []byte) ([]byte, error) {
		return dnsutil.ExchangeTCP(ctx, dial, q)
	})
}

func gatewayLookupWithTTL(dial func(context.Context) (net.Conn, error)) lookupAnswerFunc {
	return lookupAWithTTL(func(ctx context.Context, q []byte) ([]byte, error) {
		return dnsutil.ExchangeTCP(ctx, dial, q)
	})
}

type gatewayDNS struct {
	server         string
	udp, tcp       lookupIPFunc
	udpTTL, tcpTTL lookupAnswerFunc
}

func (g *gatewayDNS) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ans, err := g.lookupWithTTL(ctx, host)
	return ans.ips, err
}

func (g *gatewayDNS) lookupWithTTL(ctx context.Context, host string) (dnsAnswer, error) {
	udpFn, tcpFn := g.udpTTL, g.tcpTTL
	if udpFn == nil {
		udpFn = wrapLookupIP(g.udp)
	}
	if tcpFn == nil {
		tcpFn = wrapLookupIP(g.tcp)
	}
	if udpFn == nil && tcpFn == nil {
		return dnsAnswer{}, fmt.Errorf("no VPN authorization for %s:53/udp or %s:53/tcp: %w", g.server, g.server, atrust.ErrResourceNotFound)
	}
	if tcpFn == nil {
		return udpFn(ctx, host)
	}
	if udpFn == nil {
		return tcpFn(ctx, host)
	}
	return lookupAnswerWithTCPFallback(ctx, host, udpFn, tcpFn, remoteDNSTCPFallbackDelay)
}

func newSessionRouter(vpn vpnDialer, snapshot policySnapshot, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	router := &Router{vpn: vpn, policy: snapshot, direct: dial, system: resolver}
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
		if udpAllowed && r.vpn != nil {
			route := atrust.L3Route{AppID: udp.AppID, NodeGroupID: udp.NodeGroupID}
			dns.udpTTL = lookupAWithTTL(func(ctx context.Context, q []byte) ([]byte, error) { return r.vpn.QueryDNS(ctx, ip, route, q) })
			dns.udp = func(ctx context.Context, host string) ([]netip.Addr, error) {
				ans, err := dns.udpTTL(ctx, host)
				return ans.ips, err
			}
		}
		if tcpAllowed {
			route, err := tcp.tcpRoute("tcp")
			dns.tcpTTL = gatewayLookupWithTTL(func(ctx context.Context) (net.Conn, error) {
				if err != nil {
					return nil, err
				}
				return r.vpn.DialTCP(ctx, address, *route)
			})
			dns.tcp = func(ctx context.Context, host string) ([]netip.Addr, error) {
				ans, err := dns.tcpTTL(ctx, host)
				return ans.ips, err
			}
		}
	}
	return gateways
}
