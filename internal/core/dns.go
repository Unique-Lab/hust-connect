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

	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
)

const remoteDNSTCPFallbackDelay = 300 * time.Millisecond
const gatewayDNSFailoverDelay = 2 * time.Second

var campusDNSSuffixes = []string{"hust.edu.cn", "tjmu.edu.cn"}

type lookupIPFunc func(context.Context, string, string) ([]net.IP, error)

func lookupIPWithTCPFallback(ctx context.Context, host string, udpLookup, tcpLookup lookupIPFunc, fallbackDelay time.Duration) ([]net.IP, bool, error) {
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		ips []net.IP
		err error
		tcp bool
	}
	results := make(chan result, 2)
	lookup := func(fn lookupIPFunc, tcp bool) {
		ips, err := fn(lookupCtx, "ip4", host)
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

type gatewayDNS struct {
	server         string
	udp, tcp       *net.Resolver
	preferTCPUntil atomic.Int64
}

func (g *gatewayDNS) lookup(ctx context.Context, host string) ([]net.IP, error) {
	if g.udp == nil && g.tcp == nil {
		return nil, fmt.Errorf("no VPN authorization for %s:53/udp or %s:53/tcp: %w", g.server, g.server, atrust.ErrResourceNotFound)
	}
	if g.preferTCPUntil.Load() > time.Now().Unix() {
		if ips, err := g.tcp.LookupIP(ctx, "ip4", host); err == nil {
			return ips, nil
		}
		g.preferTCPUntil.Store(0)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return g.udp.LookupIP(ctx, "ip4", host)
	}
	ips, udpFailed, err := lookupIPWithTCPFallback(ctx, host, g.udp.LookupIP, g.tcp.LookupIP, remoteDNSTCPFallbackDelay)
	if err == nil && udpFailed {
		g.preferTCPUntil.Store(time.Now().Add(10 * time.Minute).Unix())
	}
	return ips, err
}

// net.Resolver does not expose DNS record TTLs. Bound reuse of gateway answers
// to one minute so address changes become visible to new connections.
const gatewayDNSCacheTTL = time.Minute

func newSessionRouter(stack Stack, snapshot policySnapshot, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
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
		ip := net.ParseIP(server).To4()
		if ip == nil {
			continue
		}
		gateways = append(gateways, gatewayDNS{server: server})
		dns := &gateways[len(gateways)-1]
		udp, udpAllowed := r.policy.ip.MatchTunnel(ip, "udp", 53)
		tcp, tcpAllowed := r.policy.ip.MatchTunnel(ip, "tcp", 53)
		if !udpAllowed && !tcpAllowed {
			continue
		}
		address := net.JoinHostPort(ip.String(), "53")
		newResolver := func(forceTCP bool) *net.Resolver {
			return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				rule, allowed := udp, udpAllowed
				if forceTCP || network == "tcp" {
					network, rule, allowed = "tcp", tcp, tcpAllowed
				}
				if !allowed {
					return nil, fmt.Errorf("gateway DNS %s:53/%s: %w", server, network, atrust.ErrResourceNotFound)
				}
				return r.dispatch(ctx, r.vpnDecision(network, "gateway_dns", rule.Route()), network, address, ip, 53)
			}}
		}
		dns.udp = newResolver(false)
		dns.tcp = newResolver(true)
	}
	return gateways
}
