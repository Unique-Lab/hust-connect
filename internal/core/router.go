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

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
)

type vpnDialer interface {
	DialTCP(context.Context, netip.AddrPort, atrust.TCPRoute) (net.Conn, error)
	QueryDNS(context.Context, netip.Addr, atrust.L3Route, []byte) ([]byte, error)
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
		host = dnsutil.NormalizeHostname(host)
		if host == "" {
			return nil, errors.New("empty destination host")
		}
	}
	return d.dial(ctx, network, host, netip.AddrPortFrom(ip, uint16(port)), false)
}

// A nonempty name takes precedence over the captured address. A synthetic
// destination identifies a name only, never an authorized IP route.
func (d *Router) dial(ctx context.Context, network, host string, dst netip.AddrPort, allowDeniedFallback bool) (net.Conn, error) {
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
	if dst.Addr().Zone() != "" {
		return d.dispatch(ctx, routeDecision{kind: routeDirect}, network, dst)
	}
	ips := []netip.Addr{dst.Addr()}
	var selected *DomainResource
	offset := 0
	if host != "" {
		// Forward non-campus hostnames directly to the upstream proxy so its
		// own domain rules and Fake-IP handling remain intact. Campus hosts
		// must still resolve so IP/CIDR tunnel rules can match them.
		if d.upstream != nil && protocol == "tcp" && !isCampusHost(host) {
			if rule := d.policy.domain.SelectTunnel(host, protocol, port); rule == nil {
				return d.upstream(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)))
			}
		}
		var err error
		ips, selected, err = d.resolve(ctx, host, protocol, port)
		if err != nil {
			return nil, err
		}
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
		destination := netip.AddrPortFrom(ip, dst.Port())
		decision := d.selectRoute(host, protocol, destination, selected)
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
			return conn, nil
		}
		if allowDeniedFallback && decision.kind == routeTCP && errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) {
			return d.dispatch(ctx, routeDecision{kind: routeDirect}, network, destination)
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

func (r *Router) dispatch(ctx context.Context, decision routeDecision, network string, dst netip.AddrPort) (net.Conn, error) {
	switch decision.kind {
	case routeDirect:
		if r.upstream != nil && (network == "tcp" || network == "tcp4" || network == "tcp6") {
			return r.upstream(ctx, network, dst.String())
		}
		return r.direct(ctx, network, dst.String())
	case routeTCP:
		return r.stack.DialTCP(ctx, dst, decision.resource)
	case routeL3:
		return nil, ErrUnsupportedL3Transport
	case routeReject:
		return nil, fmt.Errorf("VPN route for %s requires IPv4", decision.resource.Host)
	default:
		panic("unknown route decision")
	}
}

type routeKind string

const (
	routeDirect routeKind = "direct"
	routeTCP    routeKind = "atrust_tcp"
	routeL3     routeKind = "atrust_l3"
	routeReject routeKind = "reject"
)

type routeDecision struct {
	kind     routeKind
	resource atrust.TCPRoute
}

func (r policyRule) vpnDecision(protocol string) routeDecision {
	kind := routeL3
	if protocol == "tcp" && !r.EnableTCPPrefL3 {
		kind = routeTCP
	}
	return routeDecision{kind: kind, resource: atrust.TCPRoute{AppID: r.AppID, NodeGroupID: r.NodeGroupID}}
}

// ErrUnsupportedL3Transport is returned when a policy requires generic L3
// tunneling (non-DNS UDP or TCP with EnableTCPPrefL3) not supported by the
// simplified data plane.
var ErrUnsupportedL3Transport = errors.New("generic L3 tunnel transport is not supported")

func (d *Router) selectRoute(host, protocol string, destination netip.AddrPort, domain *DomainResource) routeDecision {
	if domain != nil {
		decision := domain.vpnDecision(protocol)
		decision.resource.Host = host
		decision.resource.AddrPretend = domain.AddrPretend
		if !destination.Addr().Is4() {
			decision.kind = routeReject
		}
		return decision
	}
	rule, ok := d.policy.ip.MatchTunnel(destination.Addr(), protocol, int(destination.Port()))
	if !ok {
		return routeDecision{kind: routeDirect}
	}
	return rule.vpnDecision(protocol)
}
