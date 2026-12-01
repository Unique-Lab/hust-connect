// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package dial

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/HIkaede/hust-connect/internal/core/client"
	"github.com/HIkaede/hust-connect/internal/core/ipresource"
	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/resolve"
	"github.com/HIkaede/hust-connect/internal/core/stack"
)

type Dialer struct {
	stack         stack.Stack
	resolver      *resolve.Resolver
	resourceIndex *ipresource.Index
	direct        net.Dialer
}

func (d *Dialer) dialDirect(ctx context.Context, network, address string) (net.Conn, error) {
	log.Printf("%s -> DIRECT", address)
	return d.direct.DialContext(ctx, network, address)
}

func (d *Dialer) DialIPPort(ctx context.Context, network, address string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip.To4() == nil || (network != "tcp" && network != "udp") {
		return d.dialDirect(ctx, network, address)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("invalid destination port")
	}

	var resources []client.DomainResource
	switch value := ctx.Value(resolve.ContextKeyDomainResource).(type) {
	case []client.DomainResource:
		resources = value
	case client.DomainResource:
		resources = []client.DomainResource{value}
	}
	if resource, matched := matchDomainResourceForTunnel(resources, network, port); matched {
		ctx = context.WithValue(ctx, resolve.ContextKeyDomainResource, resource)
	} else if resource, matched := matchIPResourceForTunnel(d.resourceIndex, ip, network, port); matched {
		ctx = context.WithValue(ctx, resolve.ContextKeyIPResource, resource)
	} else {
		return d.dialDirect(ctx, network, address)
	}

	log.Printf("%s -> VPN", address)
	if network == "tcp" {
		return d.stack.DialTCP(ctx, &net.TCPAddr{IP: ip, Port: port})
	}
	return d.stack.DialUDP(ctx, &net.UDPAddr{IP: ip, Port: port})
}

func matchDomainResourceForTunnel(resources []client.DomainResource, network string, port int) (client.DomainResource, bool) {
	if network == "tcp" {
		if resource, ok := client.MatchDomainResourceWhere(resources, network, port, func(resource client.DomainResource) bool {
			return !resource.EnableTCPPrefL3
		}); ok {
			return resource, true
		}
	}
	return client.MatchDomainResource(resources, network, port)
}

func matchIPResourceForTunnel(index *ipresource.Index, target net.IP, network string, port int) (client.IPResource, bool) {
	if network == "tcp" {
		if resource, ok := index.MatchWhere(target, network, port, func(resource client.IPResource) bool {
			return !resource.EnableTCPPrefL3
		}); ok {
			return resource, true
		}
	}
	return index.Match(target, network, port)
}

func (d *Dialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return d.dialDirect(ctx, network, address)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ctx, ip, err = d.resolver.Resolve(ctx, host)
		if err != nil {
			return d.dialDirect(ctx, network, address)
		}
	}
	return d.DialIPPort(ctx, network, net.JoinHostPort(ip.String(), port))
}

func NewDialer(stack stack.Stack, resolver *resolve.Resolver, ipResources []client.IPResource) *Dialer {
	return &Dialer{
		stack:         stack,
		resolver:      resolver,
		resourceIndex: ipresource.New(ipResources),
	}
}
