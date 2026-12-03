// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

const remoteDNSTCPFallbackDelay = 300 * time.Millisecond
const gatewayDNSFailoverDelay = 2 * time.Second
const CampusDNSSuffix = "hust.edu.cn"

type lookupIPFunc func(context.Context, string, string) ([]net.IP, error)

type dnsLookupResult struct {
	ips []net.IP
	err error
}

func lookupIPWithTCPFallback(ctx context.Context, host string, udpLookup, tcpLookup lookupIPFunc, fallbackDelay time.Duration) ([]net.IP, bool, error) {
	lookupCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	udpResult := make(chan dnsLookupResult, 1)
	go func() {
		ips, err := udpLookup(lookupCtx, "ip4", host)
		udpResult <- dnsLookupResult{ips: ips, err: err}
	}()

	timer := time.NewTimer(fallbackDelay)
	defer timer.Stop()
	var tcpResult chan dnsLookupResult
	var udpErr, tcpErr error
	udpDone := false
	tcpDone := false

	startTCP := func() {
		if tcpResult != nil {
			return
		}
		tcpResult = make(chan dnsLookupResult, 1)
		go func() {
			ips, err := tcpLookup(lookupCtx, "ip4", host)
			tcpResult <- dnsLookupResult{ips: ips, err: err}
		}()
	}

	for {
		select {
		case result := <-udpResult:
			udpDone = true
			if result.err == nil {
				return result.ips, false, nil
			}
			udpErr = result.err
			startTCP()
			if tcpDone {
				return nil, true, errors.Join(udpErr, tcpErr)
			}
		case result := <-tcpResult:
			tcpDone = true
			if result.err == nil {
				return result.ips, udpDone, nil
			}
			tcpErr = result.err
			if udpDone {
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
		return nil, fmt.Errorf("no VPN authorization for %s:53/udp or %s:53/tcp: %w", g.server, g.server, policy.ErrResourceNotFound)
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

type dnsRule struct {
	suffix  string
	servers []gatewayDNS
}

func New(stack Stack, servers []string, resources policy.DomainResources, index *policy.IPIndex) *Router {
	return NewWithUnderlay(stack, servers, resources, index, (&net.Dialer{}).DialContext, nil)
}

func NewWithUnderlay(stack Stack, servers []string, resources policy.DomainResources, index *policy.IPIndex, dial func(context.Context, string, string) (net.Conn, error), resolver *net.Resolver) *Router {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Router{
		stack:         stack,
		resourceIndex: index,
		direct:        dial,
		domainIndex:   policy.NewDomainIndex(resources),
		system:        resolver,
		gateways:      newGatewayDNS(stack, index, servers...),
		campusDNS: dnsRule{
			suffix:  CampusDNSSuffix,
			servers: newGatewayDNS(stack, index, "202.114.0.131", "202.114.0.242"),
		},
	}
}

func newGatewayDNS(stack Stack, index *policy.IPIndex, servers ...string) []gatewayDNS {
	var gateways []gatewayDNS
	for _, server := range servers {
		ip := net.ParseIP(server).To4()
		if ip == nil {
			continue
		}
		dns := gatewayDNS{server: server}
		_, udpAllowed := index.MatchTunnel(ip, "udp", 53)
		_, tcpAllowed := index.MatchTunnel(ip, "tcp", 53)
		if !udpAllowed && !tcpAllowed {
			gateways = append(gateways, dns)
			continue
		}
		newResolver := func(forceTCP bool) *net.Resolver {
			return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				if forceTCP {
					network = "tcp"
				}
				rule, ok := index.MatchTunnel(ip, network, 53)
				if !ok {
					return nil, fmt.Errorf("gateway DNS %s:53/%s: %w", server, network, policy.ErrResourceNotFound)
				}
				if network == "tcp" {
					return stack.DialTCP(ctx, &net.TCPAddr{IP: ip, Port: 53}, rule.Route())
				}
				return stack.DialUDP(ctx, &net.UDPAddr{IP: ip, Port: 53}, rule.Route())
			}}
		}
		dns.udp = newResolver(false)
		dns.tcp = newResolver(true)
		gateways = append(gateways, dns)
	}
	return gateways
}
