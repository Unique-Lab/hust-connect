// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"github.com/Unique-Lab/hust-connect/internal/core/netstack"
)

type PacketDevice = netstack.PacketDevice

var (
	ErrDeviceRequired = errors.New("TUN device is required")
	ErrConfig         = errors.New("TUN requires a bypass dialer, public DNS, IPv4 MTU between 576 and 65535, and a virtual IPv4 DNS address outside the reserved domain prefix")
)

type Options struct {
	// DNS is the virtual DNS address configured on the TUN interface.
	DNS netip.Addr
	// FallbackDNS lists routed resolvers where only campus queries use split DNS.
	FallbackDNS []netip.Addr
	// DomainPrefix is reserved and routed to TUN by the platform. It holds
	// synthetic addresses for domain resources so shared IPs stay distinct.
	DomainPrefix netip.Prefix
	// Counters optionally records packet I/O for this attachment.
	Counters *Counters
}

type Stats struct {
	PacketsRead, BytesRead       uint64
	PacketsWritten, BytesWritten uint64
}

// Counters may be sampled while the TUN is running.
type Counters struct {
	packetsRead, bytesRead       atomic.Uint64
	packetsWritten, bytesWritten atomic.Uint64
}

func (c *Counters) Snapshot() Stats {
	return Stats{
		PacketsRead: c.packetsRead.Load(), BytesRead: c.bytesRead.Load(),
		PacketsWritten: c.packetsWritten.Load(), BytesWritten: c.bytesWritten.Load(),
	}
}

type meteredTUN struct {
	PacketDevice
	counters *Counters
}

func (d meteredTUN) ReadPacket(p []byte) (int, error) {
	n, err := d.PacketDevice.ReadPacket(p)
	if err == nil && n > 0 && n <= len(p) {
		d.counters.packetsRead.Add(1)
		d.counters.bytesRead.Add(uint64(n))
	}
	return n, err
}

func (d meteredTUN) WritePacket(p []byte) (int, error) {
	n, err := d.PacketDevice.WritePacket(p)
	if err == nil && n == len(p) {
		d.counters.packetsWritten.Add(1)
		d.counters.bytesWritten.Add(uint64(n))
	}
	return n, err
}

// Run owns the platform-configured IPv4 device through startup and cleanup.
// The platform configures routing and supplies a device whose Close unblocks I/O.
func Run(ctx context.Context, device PacketDevice, options Options, ready func(), generation uint64,
	lookup func(context.Context, string) ([]net.IP, bool, error),
	isCampusHost func(string) bool,
	dial func(context.Context, string, string, netip.Addr, bool) (net.Conn, error),
) error {
	if device == nil {
		return ErrDeviceRequired
	}
	mtu := device.MTU()
	if mtu < 576 || mtu > 65535 ||
		!options.DNS.Is4() || options.DNS.IsUnspecified() || options.DNS.IsMulticast() ||
		!options.DomainPrefix.Addr().Is4() || options.DomainPrefix.Bits() < 1 || options.DomainPrefix.Bits() > 30 ||
		options.DomainPrefix != options.DomainPrefix.Masked() || options.DomainPrefix.Contains(options.DNS) {
		return errors.Join(ErrConfig, device.Close())
	}
	if options.Counters != nil {
		device = meteredTUN{PacketDevice: device, counters: options.Counters}
	}

	dns := newTUNDNS(options.DomainPrefix, isCampusHost, func(ctx context.Context, host string) ([]net.IP, bool, error) {
		return lookup(log.StartRouteTrace(ctx, "tun-dns", generation), host)
	})
	return netstack.RunTUN(ctx, device, mtu, ready, func(ctx context.Context, network string, destination netip.AddrPort, client net.Conn) {
		if destination.Port() == 53 {
			switch {
			case destination.Addr() == options.DNS:
				dns.serve(ctx, network, client, nil)
				return
			case slices.Contains(options.FallbackDNS, destination.Addr()):
				dns.serve(ctx, network, client, func(ctx context.Context) (net.Conn, error) {
					return dial(ctx, network+"4", destination.String(), destination.Addr(), false)
				})
				return
			}
		}

		ctx = log.StartRouteTrace(ctx, "tun", generation)
		addr, synthetic := dns.flowAddress(destination)
		if addr == "" {
			log.RouteTracef(ctx, "stage=inbound result=unknown-synthetic-address")
			return
		}
		if log.RouteTraceEnabled(ctx) {
			log.RouteTracef(ctx, "stage=inbound captured=%s port=%d network=%s synthetic=%t",
				log.RouteTag(destination.Addr().String()), destination.Port(), network, synthetic)
		}
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		upstream, err := dial(dialCtx, network+"4", addr, destination.Addr(), synthetic)
		cancel()
		if err != nil {
			return
		}
		defer upstream.Close()
		stop := context.AfterFunc(ctx, func() { _ = upstream.Close() })
		defer stop()

		if network == "tcp" {
			relayTUNTCP(client, upstream)
		} else {
			relayTUNUDP(client, upstream)
		}
	})
}

func (dns *tunDNS) flowAddress(destination netip.AddrPort) (string, bool) {
	if !dns.prefix.Contains(destination.Addr()) {
		return destination.String(), false
	}
	dns.mu.Lock()
	host := dns.hostByIP[destination.Addr()]
	dns.mu.Unlock()
	if host == "" {
		return "", true
	}
	// DNS cannot see the port or protocol. The router chooses the VPN or direct route per flow.
	return net.JoinHostPort(host, strconv.Itoa(int(destination.Port()))), true
}

func relayBoth(a, b net.Conn, transfer func(dst, src net.Conn)) {
	var flows sync.WaitGroup
	flows.Go(func() { transfer(a, b) })
	transfer(b, a)
	flows.Wait()
}

func relayTUNTCP(a, b net.Conn) {
	relayBoth(a, b, func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err == nil {
			if conn, ok := dst.(interface{ CloseWrite() error }); ok && conn.CloseWrite() == nil {
				return
			}
		}
		_ = dst.Close()
		_ = src.Close()
	})
}

func relayTUNUDP(a, b net.Conn) {
	const idle = time.Minute
	refresh := func() {
		deadline := time.Now().Add(idle)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
	}
	refresh()
	relayBoth(a, b, func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if err != nil {
				break
			}
			refresh()
			if written, err := dst.Write(buf[:n]); err != nil || written != n {
				break
			}
		}
		_ = dst.Close()
		_ = src.Close()
	})
}
