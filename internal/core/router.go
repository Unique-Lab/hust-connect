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
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type vpnDialer interface {
	dialVPN(context.Context, string, netip.AddrPort, routeDecision) (net.Conn, error)
}

func (d *Router) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort(network, portText)
	if err != nil {
		return nil, errors.New("invalid destination port")
	}
	ip, err := netip.ParseAddr(host)
	if err == nil {
		host = ""
	} else {
		host = NormalizeHostname(host)
		if host == "" {
			return nil, errors.New("empty destination host")
		}
	}
	return d.dial(ctx, network, host, netip.AddrPortFrom(ip, uint16(port)), false)
}

// A nonempty name takes precedence over the captured address. A synthetic
// destination identifies a name only, never an authorized IP route.
func (d *Router) dial(ctx context.Context, network, host string, dst netip.AddrPort, allowDeniedFallback bool) (_ net.Conn, retErr error) {
	var exit routeKind
	var fallback bool
	if log.RouteTraceEnabled(ctx) {
		defer func() {
			if retErr != nil {
				exit = "none"
			}
			log.RouteTracef(ctx, "stage=final exit=%s fallback=%t", exit, fallback)
		}()
	}
	var protocol string
	switch network {
	case "tcp", "tcp4", "tcp6":
		protocol = "tcp"
	case "udp", "udp4", "udp6":
		protocol = "udp"
	default:
		return nil, errors.New("unsupported flow transport")
	}
	port := int(dst.Port())
	if port == 0 {
		return nil, errors.New("invalid destination port")
	}
	if log.RouteTraceEnabled(ctx) {
		name := host
		if host == "" {
			name = dst.Addr().String()
		}
		log.RouteTracef(ctx, "stage=flow protocol=%s port=%d host=%s", protocol, port, log.RouteTag(name))
	}
	if dst.Addr().Zone() != "" {
		exit = routeDirect
		return d.dispatch(ctx, routeDecision{kind: exit, reason: "scoped_address"}, network, dst)
	}
	ips := []netip.Addr{dst.Addr()}
	var selected *DomainResource
	offset := 0
	if host != "" {
		var err error
		ips, selected, err = d.resolve(ctx, host, protocol, port)
		if err != nil {
			return nil, err
		}
		// Rotate only the iteration order, never the shared DNS answers.
		if selected != nil && len(selected.Addresses) > 1 {
			offset = int((selected.cursor.Add(1) - 1) % uint64(len(ips)))
		}
	}
	var failures []error
	for i := range ips {
		ip := ips[(i+offset)%len(ips)].Unmap()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if (strings.HasSuffix(network, "4") && !ip.Is4()) || (strings.HasSuffix(network, "6") && ip.Is4()) {
			continue
		}
		if len(failures) != 0 && log.RouteTraceEnabled(ctx) {
			log.RouteTracef(ctx, "stage=retry reason=next_dns_answer")
		}
		destination := netip.AddrPortFrom(ip, dst.Port())
		decision := d.selectRoute(ctx, host, protocol, destination, selected)
		// Let a second DNS answer get a turn even if the first silently drops SYNs.
		attempt := ctx
		cancel := func() {}
		if i+1 < len(ips) {
			budget := 5 * time.Second
			if deadline, ok := ctx.Deadline(); ok {
				budget = min(budget, time.Until(deadline)/time.Duration(len(ips)-i))
			}
			attempt, cancel = context.WithTimeout(ctx, budget)
		}
		conn, err := d.dispatch(attempt, decision, network, destination)
		cancel()
		if err == nil {
			exit = decision.kind
			return conn, nil
		}
		if allowDeniedFallback && decision.kind == routeTCP && errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) {
			// TUN can capture publicly reachable addresses within a VPN prefix.
			fallback, exit = true, routeDirect
			log.RouteTracef(ctx, "stage=fallback initial=tcp-tunnel status=0x02 next=direct")
			return d.dispatch(ctx, routeDecision{kind: exit, reason: "tun_public_ipv4_denied"}, network, destination)
		}
		failures = append(failures, fmt.Errorf("%s: %w", destination, err))
	}
	if len(failures) == 0 {
		if host == "" {
			host = dst.Addr().String()
		}
		return nil, fmt.Errorf("no %s address for %s", network, host)
	}
	return nil, errors.Join(failures...)
}

func (d *Router) selectRoute(ctx context.Context, host, protocol string, destination netip.AddrPort, domain *DomainResource) routeDecision {
	if domain != nil {
		route := Route{policyRule: domain.policyRule, Host: host, AddrPretend: domain.AddrPretend}
		if !destination.Addr().Is4() {
			return routeDecision{kind: routeReject, reason: "vpn_requires_ipv4", resource: route, reject: fmt.Errorf("VPN route for %s requires IPv4", host)}
		}
		return d.vpnDecision(protocol, "domain_rule", route)
	}
	var report func(Candidate)
	if log.RouteTraceEnabled(ctx) {
		var emit func()
		report, emit = traceCandidates(ctx, "ip", destination.String())
		defer emit()
	}
	rule, ok := d.policy.ip.SelectTunnel(destination.Addr(), protocol, int(destination.Port()), report)
	if !ok {
		return routeDecision{kind: routeDirect, reason: "no_vpn_resource"}
	}
	return d.vpnDecision(protocol, "ip_rule", Route{policyRule: rule})
}
