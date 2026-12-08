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
	"strconv"
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type Stack interface {
	DialTCPTunnel(ctx context.Context, addr *net.TCPAddr, route Route) (net.Conn, error)
	DialL3TCP(ctx context.Context, addr *net.TCPAddr, route Route) (net.Conn, error)
	DialUDP(ctx context.Context, addr *net.UDPAddr, route Route) (net.Conn, error)
}

func (d *Router) dialContext(ctx context.Context, network, address string, allowDeniedFallback bool) (_ net.Conn, retErr error) {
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
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort(protocol, portText)
	if err != nil || port < 1 {
		return nil, errors.New("invalid destination port")
	}
	if log.RouteTraceEnabled(ctx) {
		log.RouteTracef(ctx, "stage=flow protocol=%s port=%d host=%s", protocol, port, log.RouteTag(NormalizeHostname(host)))
	}

	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
		exit = routeDirect
		return d.dispatch(ctx, routeDecision{kind: exit, reason: "scoped_address"}, network, address, nil, 0)
	}
	ips := []net.IP{net.ParseIP(host)}
	var selected *Route
	if ips[0] == nil {
		ips, selected, err = d.resolve(ctx, host, protocol, port)
		if err != nil {
			return nil, err
		}
	}
	var failures []error
	for i, ip := range ips {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if (strings.HasSuffix(network, "4") && ip.To4() == nil) || (strings.HasSuffix(network, "6") && ip.To4() != nil) {
			continue
		}
		if len(failures) != 0 && log.RouteTraceEnabled(ctx) {
			log.RouteTracef(ctx, "stage=retry reason=next_dns_answer")
		}
		destination := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		decision := d.selectRoute(ctx, host, protocol, destination, ip, port, selected)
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
		conn, err := d.dispatch(attempt, decision, network, destination, ip, port)
		cancel()
		if err == nil {
			exit = decision.kind
			return conn, nil
		}
		if allowDeniedFallback && decision.kind == routeTCP && errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) {
			// TUN can capture publicly reachable addresses within a VPN prefix.
			fallback, exit = true, routeDirect
			log.RouteTracef(ctx, "stage=fallback initial=tcp-tunnel status=0x02 next=direct")
			return d.dispatch(ctx, routeDecision{kind: exit, reason: "tun_public_ipv4_denied"}, network, destination, ip, port)
		}
		failures = append(failures, fmt.Errorf("%s: %w", destination, err))
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("no %s address for %s", network, host)
	}
	return nil, errors.Join(failures...)
}

func (d *Router) selectRoute(ctx context.Context, host, protocol, destination string, ip net.IP, port int, domain *Route) routeDecision {
	if domain != nil {
		if ip.To4() == nil {
			return routeDecision{kind: routeReject, reason: "vpn_requires_ipv4", resource: *domain, reject: fmt.Errorf("VPN route for %s requires IPv4", host)}
		}
		return d.vpnDecision(protocol, "domain_rule", *domain)
	}
	report, emit := traceCandidates(ctx, "ip", destination)
	rule, ok := d.policy.ip.SelectTunnel(ip, protocol, port, report)
	emit()
	if !ok {
		return routeDecision{kind: routeDirect, reason: "no_vpn_resource"}
	}
	return d.vpnDecision(protocol, "ip_rule", rule.Route())
}
