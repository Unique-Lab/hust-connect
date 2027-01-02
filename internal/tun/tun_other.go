//go:build !linux || android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/Unique-Lab/hust-connect/internal/netstack"
)

func runPlatformTUN(ctx context.Context, device PacketDevice, mtu uint32, ready func(), dns netip.Addr, _ []netip.Addr, resolver *tunDNS, handle func(context.Context, string, netip.AddrPort, net.Conn)) error {
	err := netstack.RunTUN(ctx, device, mtu, ready, dns, resolver.serveUDP, handle)
	var ce *netstack.TUNCloseError
	if errors.As(err, &ce) {
		return errors.Join(err, &TUNCloseError{Err: ce.Err})
	}
	return err
}
