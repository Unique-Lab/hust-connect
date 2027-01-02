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
	"github.com/Unique-Lab/hust-connect/internal/log"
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
		return d.dialDirect(ctx, network, dst)
	}
	ips := []netip.Addr{dst.Addr()}
	var selected *DomainResource
	offset := 0
	if host != "" {
		// Forward non-campus hostnames directly to the upstream proxy so its
		// own domain rules and Fake-IP handling remain intact. Campus hosts
		// must still resolve so IP/CIDR tunnel rules can match them.
		selected = d.policy.domain.SelectTunnel(host, protocol, port)
		if selected == nil && d.upstream != nil && protocol == "tcp" && !isCampusHost(host) {
			return d.upstream(ctx, network, net.JoinHostPort(host, strconv.Itoa(port)))
		}
		var err error
		ips, err = d.resolveHost(ctx, host, selected, false)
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
		route, hasRoute, err := d.tunnelRoute(host, protocol, destination, selected)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", destination, err))
			continue
		}
		conn, err := d.dialDestination(ctx, network, destination, route, hasRoute, len(ips)-i)
		if err == nil {
			return conn, nil
		}
		if allowDeniedFallback && hasRoute && errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) {
			log.RouteTracef(ctx, "stage=fallback initial=tcp-tunnel status=0x02 next=direct")
			conn, err := d.dialDirect(ctx, network, destination)
			if err == nil {
				log.RouteTracef(ctx, "stage=final exit=direct fallback=true")
			}
			return conn, err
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

func (d *Router) dialDestination(ctx context.Context, network string, destination netip.AddrPort, route atrust.TCPRoute, hasRoute bool, remaining int) (net.Conn, error) {
	if remaining > 1 {
		budget := 5 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(deadline)/time.Duration(remaining))
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	if !hasRoute {
		return d.dialDirect(ctx, network, destination)
	}
	return d.vpn.DialTCP(ctx, destination, route)
}

func (r *Router) dialDirect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	if r.upstream != nil && strings.HasPrefix(network, "tcp") {
		return r.upstream(ctx, network, dst.String())
	}
	return r.direct(ctx, network, dst.String())
}

// ErrUnsupportedL3Transport prevents sending an L3-only resource directly.
var ErrUnsupportedL3Transport = errors.New("generic L3 tunnel transport is not supported")

// Only an unmatched destination may return hasRoute=false without an error.
func (r *Router) tunnelRoute(host, protocol string, dst netip.AddrPort, domain *DomainResource) (atrust.TCPRoute, bool, error) {
	if domain == nil {
		rule, ok := r.policy.ip.MatchTunnel(dst.Addr(), protocol, int(dst.Port()))
		if !ok {
			return atrust.TCPRoute{}, false, nil
		}
		route, err := rule.tcpRoute(protocol)
		return route, err == nil, err
	}
	if !dst.Addr().Is4() {
		return atrust.TCPRoute{}, false, fmt.Errorf("VPN route for %s requires IPv4", host)
	}
	route, err := domain.tcpRoute(protocol)
	if err != nil {
		return atrust.TCPRoute{}, false, err
	}
	route.Host, route.AddrPretend = host, domain.AddrPretend
	return route, true, nil
}

func (rule policyRule) tcpRoute(protocol string) (atrust.TCPRoute, error) {
	if protocol != "tcp" || rule.EnableTCPPrefL3 {
		return atrust.TCPRoute{}, ErrUnsupportedL3Transport
	}
	return atrust.TCPRoute{AppID: rule.AppID, NodeGroupID: rule.NodeGroupID}, nil
}
