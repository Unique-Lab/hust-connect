// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/Unique-Lab/hust-connect/internal/tun"
)

type PacketDevice = tun.PacketDevice
type TUNOptions = tun.Options
type TUNCounters = tun.Counters
type TUNStats = tun.Stats

// TUNCapture returns destination prefixes and split DNS suffixes for the
// authenticated session. Resource authorization still happens per flow.
func (c *Connection) TUNCapture() ([]netip.Prefix, []string) {
	return c.router.policy.ip.TUNPrefixes(), slices.Clone(c.router.policy.domains)
}

// RunTUN owns the supplied device and binds its lifetime to this connection.
func (c *Connection) RunTUN(ctx context.Context, device PacketDevice, options TUNOptions, ready func()) error {
	if device == nil {
		return tun.ErrDeviceRequired
	}
	if !c.tunReady {
		return errors.Join(tun.ErrConfig, device.Close())
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(c.lifecycle, func() { cancel(c.Err()) })
	defer stop()
	if err := c.Err(); err != nil {
		cancel(err)
	}
	return tun.Run(ctx, device, options, ready, c.router.policy.generation, c.router.LookupTUNHost, isCampusHost,
		func(ctx context.Context, network, address string, captured netip.Addr, synthetic bool) (net.Conn, error) {
			allowDeniedFallback := network == "tcp4" && !synthetic && IsPublicTUNIPv4(captured)
			return c.dialContext(ctx, network, address, allowDeniedFallback)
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
