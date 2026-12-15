// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/netstack"
	"github.com/Unique-Lab/hust-connect/internal/tun"
)

type PacketDevice = tun.PacketDevice
type TUNCloseError = netstack.TUNCloseError

func CloseTUNDevice(device PacketDevice) error { return netstack.CloseTUNDevice(device) }

type TUNOptions = tun.Options

// TUNPrefixes returns destination prefixes for the authenticated session.
// Resource authorization still happens per flow.
func (c *Connection) TUNPrefixes() []netip.Prefix {
	return c.data.router.policy.ip.TUNPrefixes()
}

// TUNDomains returns split DNS suffixes for the authenticated session.
func (c *Connection) TUNDomains() []string {
	policy := c.data.router.policy
	domains := make([]string, 0, len(campusDNSSuffixes)+len(policy.domain.bySuffix))
	domains = append(domains, campusDNSSuffixes...)
	for key := range policy.domain.bySuffix {
		if domain := strings.TrimPrefix(key, "."); domain != "" {
			domains = append(domains, domain)
		}
	}
	return domains
}

// RunTUN owns the supplied device and binds its lifetime to this connection.
func (c *Connection) RunTUN(ctx context.Context, device PacketDevice, options TUNOptions, ready func()) error {
	if device == nil {
		return tun.ErrDeviceRequired
	}
	if !c.data.tunReady {
		return errors.Join(tun.ErrConfig, CloseTUNDevice(device))
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(c.lifecycle, func() { cancel(c.Err()) })
	defer stop()
	if err := c.Err(); err != nil {
		cancel(err)
	}
	return tun.Run(ctx, device, options, ready, c.data.router.policy.generation, c.data.router.LookupTUNHost, isCampusHost,
		func(ctx context.Context, network, host string, dst netip.AddrPort) (net.Conn, error) {
			allowDeniedFallback := network == "tcp4" && host == "" && IsPublicTUNIPv4(dst.Addr())
			return c.data.router.dial(ctx, network, host, dst, allowDeniedFallback)
		})
}

var (
	sharedIPv4Space    = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkIPv4Space = netip.MustParsePrefix("198.18.0.0/15")
)

// IsPublicTUNIPv4 excludes private, shared and synthetic address space.
func IsPublicTUNIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!sharedIPv4Space.Contains(ip) && !benchmarkIPv4Space.Contains(ip)
}
