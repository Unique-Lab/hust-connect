// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/tun"
	"golang.org/x/net/dns/dnsmessage"
)

const remoteDNSTCPFallbackDelay = 300 * time.Millisecond
const gatewayDNSFailoverDelay = 2 * time.Second

var campusDNSSuffixes = []string{"hust.edu.cn", "tjmu.edu.cn"}

type lookupIPFunc func(context.Context, string) ([]netip.Addr, error)

func lookupIPWithTCPFallback(ctx context.Context, host string, udpLookup, tcpLookup lookupIPFunc, fallbackDelay time.Duration) ([]netip.Addr, bool, error) {
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		ips []netip.Addr
		err error
		tcp bool
	}
	results := make(chan result, 2)
	lookup := func(fn lookupIPFunc, tcp bool) {
		ips, err := fn(lookupCtx, host)
		results <- result{ips: ips, err: err, tcp: tcp}
	}
	go lookup(udpLookup, false)
	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()
	startTCP := func() {
		if tcpLookup != nil {
			go lookup(tcpLookup, true)
			tcpLookup = nil
		}
	}

	var udpErr, tcpErr error
	for {
		select {
		case got := <-results:
			if got.err == nil {
				return got.ips, udpErr != nil, nil
			}
			if got.tcp {
				tcpErr = got.err
			} else {
				udpErr = got.err
				startTCP()
			}
			if udpErr != nil && tcpErr != nil {
				return nil, true, errors.Join(udpErr, tcpErr)
			}
		case <-timer.C:
			startTCP()
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// net.Resolver validates the response but reports both NXDOMAIN and NODATA
// as IsNotFound. Record just the RCODE of its final read for this A lookup.
type dnsStream struct {
	net.Conn
	code   *atomic.Int32
	header [6]byte // two-byte length, ID, flags
	n      int
}

func (s *dnsStream) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	s.n += copy(s.header[s.n:], b[:n])
	if s.n == len(s.header) {
		s.code.Store(int32(s.header[5] & 15))
	}
	return n, err
}

type dnsPacket struct {
	net.PacketConn
	conn net.Conn
	code *atomic.Int32
}

func (p *dnsPacket) RemoteAddr() net.Addr        { return p.conn.RemoteAddr() }
func (p *dnsPacket) Write(b []byte) (int, error) { return p.conn.Write(b) }
func (p *dnsPacket) Read(b []byte) (int, error) {
	n, err := p.conn.Read(b)
	if n >= 4 {
		p.code.Store(int32(b[3] & 15))
	}
	return n, err
}

func gatewayLookup(dial func(context.Context, string) (net.Conn, error)) lookupIPFunc {
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		// net.Resolver may continue a read until its own deadline after
		// LookupIP returns on cancellation. Tie the sockets to this attempt.
		attempt, cancel := context.WithCancel(ctx)
		defer cancel()
		var code atomic.Int32
		code.Store(-1)
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := dial(ctx, network)
			if err != nil {
				return nil, err
			}
			context.AfterFunc(attempt, func() { _ = conn.Close() })
			if packets, ok := conn.(net.PacketConn); ok {
				return &dnsPacket{packets, conn, &code}, nil
			}
			return &dnsStream{Conn: conn, code: &code}, nil
		}}
		ips, err := resolver.LookupNetIP(attempt, "ip4", host)
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			rc := dnsmessage.RCode(code.Load())
			if rc != dnsmessage.RCodeNameError && rc != dnsmessage.RCodeSuccess {
				rc = dnsmessage.RCodeServerFailure
			}
			err = &tun.DNSNegative{Code: rc, Err: err}
		}
		return ips, err
	}
}

type gatewayDNS struct {
	server         string
	udp, tcp       lookupIPFunc
	preferTCPUntil atomic.Int64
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
	if g.preferTCPUntil.Load() > time.Now().Unix() {
		ips, tcpErr := g.tcp(ctx, host)
		if tcpErr == nil {
			return ips, nil
		}
		g.preferTCPUntil.Store(0)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ips, err := g.udp(ctx, host)
		if err != nil {
			return nil, errors.Join(tcpErr, err)
		}
		return ips, nil
	}
	ips, udpFailed, err := lookupIPWithTCPFallback(ctx, host, g.udp, g.tcp, remoteDNSTCPFallbackDelay)
	if err == nil && udpFailed {
		g.preferTCPUntil.Store(time.Now().Add(10 * time.Minute).Unix())
	}
	return ips, err
}

// net.Resolver does not expose DNS record TTLs. Bound reuse of gateway answers
// to one minute so address changes become visible to new connections.
const gatewayDNSCacheTTL = time.Minute

func newSessionRouter(stack vpnDialer, snapshot policySnapshot, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	router := &Router{
		stack:  stack,
		policy: snapshot,
		direct: dial,
		system: resolver,
	}
	router.gateways = router.newGatewayDNS(snapshot.dnsServers...)
	router.campusDNS = router.newGatewayDNS("202.114.0.131", "202.114.0.242")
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
		if !udpAllowed && !tcpAllowed {
			continue
		}
		address := netip.AddrPortFrom(ip, 53)
		lookup := func(forceTCP bool) lookupIPFunc {
			return gatewayLookup(func(ctx context.Context, network string) (net.Conn, error) {
				rule, allowed := udp, udpAllowed
				if forceTCP || network == "tcp" {
					network, rule, allowed = "tcp", tcp, tcpAllowed
				}
				if !allowed {
					return nil, fmt.Errorf("gateway DNS %s:53/%s: %w", server, network, atrust.ErrResourceNotFound)
				}
				return r.dispatch(ctx, r.vpnDecision(network, "gateway_dns", Route{policyRule: rule}), network, address)
			})
		}
		if udpAllowed {
			dns.udp = lookup(false)
		}
		if tcpAllowed {
			dns.tcp = lookup(true)
		}
	}
	return gateways
}
