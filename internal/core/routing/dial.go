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
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type Stack interface {
	DialTCP(ctx context.Context, addr *net.TCPAddr, route policy.Route) (net.Conn, error)
	DialUDP(ctx context.Context, addr *net.UDPAddr, route policy.Route) (net.Conn, error)
}

func (d *Router) dialDirect(ctx context.Context, network, address string) (net.Conn, error) {
	log.Printf("%s -> DIRECT", address)
	return d.direct(ctx, network, address)
}

func (d *Router) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var protocol string
	switch network {
	case "tcp", "tcp4", "tcp6":
		protocol = "tcp"
	case "udp", "udp4", "udp6":
		protocol = "udp"
	default:
		return d.dialDirect(ctx, network, address)
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort(protocol, portText)
	if err != nil || port < 1 {
		return nil, errors.New("invalid destination port")
	}

	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
		return d.dialDirect(ctx, network, address)
	}
	ips := []net.IP{net.ParseIP(host)}
	var selected *policy.Route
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
		route := selected
		if route == nil {
			if rule, ok := d.resourceIndex.MatchTunnel(ip, protocol, port); ok {
				chosen := rule.Route()
				route = &chosen
			}
		}
		destination := net.JoinHostPort(ip.String(), strconv.Itoa(port))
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
		var conn net.Conn
		switch {
		case route == nil:
			log.Printf("%s %s/%s -> DIRECT (no matching VPN resource)", host, destination, protocol)
			conn, err = d.direct(attempt, network, destination)
		case ip.To4() == nil:
			err = fmt.Errorf("VPN route for %s requires IPv4", host)
		case protocol == "tcp":
			log.Printf("%s %s/%s -> VPN", host, destination, protocol)
			conn, err = d.stack.DialTCP(attempt, &net.TCPAddr{IP: ip.To4(), Port: port}, *route)
		default:
			log.Printf("%s %s/%s -> VPN", host, destination, protocol)
			conn, err = d.stack.DialUDP(attempt, &net.UDPAddr{IP: ip.To4(), Port: port}, *route)
		}
		cancel()
		if err == nil {
			if route == nil {
				d.trace(host, "route", "direct")
			} else {
				d.trace(host, "route", "VPN")
			}
			return conn, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", destination, err))
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("no %s address for %s", network, host)
	}
	return nil, errors.Join(failures...)
}
