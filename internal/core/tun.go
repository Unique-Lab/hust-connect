// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust"
	"github.com/HIkaede/hust-connect/internal/core/policy"
	"github.com/HIkaede/hust-connect/internal/core/routing"
	"github.com/HIkaede/hust-connect/internal/core/stack/gvisor"
)

type PacketDevice = gvisor.PacketDevice

// TUNCapture returns destination prefixes and split DNS suffixes for the
// authenticated session. Resource authorization still happens per flow.
func (c *Connection) TUNCapture() ([]netip.Prefix, []string) {
	resources, _ := c.vpn.DomainResources()
	domains := []string{routing.CampusDNSSuffix}
	for domain := range resources {
		domain = strings.TrimPrefix(strings.TrimPrefix(policy.NormalizeHostname(domain), "*."), ".")
		if domain != "" {
			domains = append(domains, domain)
		}
	}
	slices.Sort(domains)
	return c.vpn.ResourceIndex().TUNPrefixes(), slices.Compact(domains)
}

type TUNOptions struct {
	// DNS is the virtual DNS address configured on the TUN interface.
	DNS netip.Addr
	// DomainPrefix is reserved and routed to TUN by the platform. It holds
	// synthetic addresses for domain resources so shared IPs stay distinct.
	DomainPrefix netip.Prefix
	// Counters optionally records packet I/O for this attachment.
	Counters *TUNCounters
}

type TUNStats struct {
	PacketsRead, BytesRead       uint64
	PacketsWritten, BytesWritten uint64
}

// TUNCounters may be sampled while the TUN is running.
type TUNCounters struct {
	packetsRead, bytesRead       atomic.Uint64
	packetsWritten, bytesWritten atomic.Uint64
}

func (c *TUNCounters) Snapshot() TUNStats {
	return TUNStats{
		PacketsRead: c.packetsRead.Load(), BytesRead: c.bytesRead.Load(),
		PacketsWritten: c.packetsWritten.Load(), BytesWritten: c.bytesWritten.Load(),
	}
}

type meteredTUN struct {
	PacketDevice
	counters *TUNCounters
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

// RunTUN serves a platform-configured raw IPv4 TUN device with this connection.
// It always takes ownership of the device, including on startup failure. Close
// must unblock packet I/O. The platform owns addresses, routes and DNS setup.
// RunTUN blocks through cleanup. Its caller still owns the aTrust connection.
// ready may be nil. If provided, it runs before the packet read loop.
func (c *Connection) RunTUN(ctx context.Context, device PacketDevice, options TUNOptions, ready func()) error {
	if device == nil {
		return errors.New("TUN device is required")
	}
	mtu := device.MTU()
	if !c.tunReady || mtu < 576 || mtu > 65535 ||
		!options.DNS.Is4() || options.DNS.IsUnspecified() || options.DNS.IsMulticast() ||
		!options.DomainPrefix.Addr().Is4() || options.DomainPrefix.Bits() < 1 || options.DomainPrefix.Bits() > 30 ||
		options.DomainPrefix != options.DomainPrefix.Masked() || options.DomainPrefix.Contains(options.DNS) {
		return errors.Join(errors.New("TUN requires a bypass dialer, public DNS, IPv4 MTU between 576 and 65535, and a virtual IPv4 DNS address outside the reserved domain prefix"), device.Close())
	}
	if options.Counters != nil {
		device = meteredTUN{PacketDevice: device, counters: options.Counters}
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	stop := context.AfterFunc(c.lifecycle, func() { cancel(c.Err()) })
	defer stop()
	if err := c.Err(); err != nil {
		cancel(err)
	}

	dns := newTUNDNS(options.DomainPrefix, c.router.LookupTUNHost)
	return gvisor.RunTUN(ctx, device, mtu, ready, func(ctx context.Context, network string, destination netip.AddrPort, client net.Conn) {
		if destination.Addr() == options.DNS && destination.Port() == 53 {
			dns.serve(ctx, network, client)
			return
		}

		addr, err := dns.flowAddress(destination)
		if err != nil {
			return
		}
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		upstream, err := c.DialContext(dialCtx, network+"4", addr)
		// A gateway denial can leave public addresses inside a campus range reachable over the underlay.
		if network == "tcp" && errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) &&
			addr == destination.String() && isPublicTUNIPv4(destination.Addr()) {
			upstream, err = c.router.DialDirect(dialCtx, "tcp4", addr)
		}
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

var (
	sharedIPv4Space    = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkIPv4Space = netip.MustParsePrefix("198.18.0.0/15")
)

func isPublicTUNIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!sharedIPv4Space.Contains(ip) && !benchmarkIPv4Space.Contains(ip)
}

func (dns *tunDNS) flowAddress(destination netip.AddrPort) (string, error) {
	if !dns.prefix.Contains(destination.Addr()) {
		return destination.String(), nil
	}
	dns.mu.Lock()
	host := dns.hostByIP[destination.Addr()]
	dns.mu.Unlock()
	if host == "" {
		return "", policy.ErrResourceNotFound
	}
	// DNS cannot see the port or protocol. The router chooses the VPN or direct route per flow.
	return net.JoinHostPort(host, strconv.Itoa(int(destination.Port()))), nil
}

func relayTUNTCP(a, b net.Conn) {
	copyAndClose := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err == nil {
			if conn, ok := dst.(interface{ CloseWrite() error }); ok && conn.CloseWrite() == nil {
				return
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}
	done := make(chan struct{})
	go func() {
		copyAndClose(a, b)
		close(done)
	}()
	copyAndClose(b, a)
	<-done
}

func relayTUNUDP(a, b net.Conn) {
	const idle = time.Minute
	refresh := func() {
		deadline := time.Now().Add(idle)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
	}
	refresh()
	copyPackets := func(dst, src net.Conn) {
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
	}
	done := make(chan struct{})
	go func() {
		copyPackets(a, b)
		close(done)
	}()
	copyPackets(b, a)
	<-done
}
