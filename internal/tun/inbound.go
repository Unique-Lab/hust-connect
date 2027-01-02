// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/log"
	"github.com/Unique-Lab/hust-connect/internal/relay"
)

var (
	ErrDomainCapacity = errors.New("TUN synthetic address pool is full")
	ErrDeviceRequired = errors.New("TUN device is required")
	ErrConfig         = errors.New("TUN requires a bypass dialer, public DNS, IPv4 MTU between 576 and 65535, and a virtual IPv4 DNS address outside the reserved domain prefix")
)

type Options struct {
	// LocalAddr is the IPv4 address configured on the TUN interface.
	LocalAddr netip.Addr
	// DNS is the virtual DNS address configured on the TUN interface.
	DNS netip.Addr
	// FallbackDNS lists routed resolvers where only campus queries use split DNS.
	FallbackDNS []netip.Addr
	// DomainPrefix is reserved and routed to TUN by the platform. It holds
	// synthetic addresses for domain resources so shared IPs stay distinct.
	DomainPrefix netip.Prefix
	// DomainStateDir enables persistent address reservations on Linux and Windows.
	// All attachments using the prefix must share the same private directory.
	DomainStateDir string
	// OnDomainError reports exhaustion or a reservation failure once per attachment.
	OnDomainError func(error)
}

// Run owns the platform-configured IPv4 device through startup and cleanup.
// The platform configures routing and supplies a device whose Close unblocks I/O.
func Run(ctx context.Context, device PacketDevice, options Options, ready func(), generation uint64,
	lookup func(context.Context, string) ([]netip.Addr, bool, time.Duration, error),
	isCampusHost func(string) bool,
	dial func(context.Context, string, string, netip.AddrPort) (net.Conn, error),
) error {
	if device == nil {
		return ErrDeviceRequired
	}
	mtu := device.MTU()
	if mtu < 576 || mtu > 65535 ||
		!options.DNS.Is4() || options.DNS.IsUnspecified() || options.DNS.IsMulticast() ||
		!options.DomainPrefix.Addr().Is4() || options.DomainPrefix.Bits() < 1 || options.DomainPrefix.Bits() > 30 ||
		options.DomainPrefix != options.DomainPrefix.Masked() || options.DomainPrefix.Contains(options.DNS) {
		return errors.Join(ErrConfig, CloseTUNDevice(device))
	}

	dns := newTUNDNS(options.DomainPrefix, nil)
	dns.lookupTTL = func(ctx context.Context, host string) ([]netip.Addr, bool, time.Duration, error) {
		return lookup(log.StartRouteTrace(ctx, "tun-dns", generation), host)
	}
	dns.isCampusHost = isCampusHost
	dns.forwardUDP = func(ctx context.Context, server netip.Addr) (net.Conn, error) {
		return dial(ctx, "udp4", "", netip.AddrPortFrom(server, 53))
	}
	if options.DomainStateDir != "" {
		closeStore, err := dns.configureDomains(options)
		if err != nil {
			return errors.Join(err, CloseTUNDevice(device))
		}
		defer closeStore()
	}
	ctx, cancel := context.WithCancelCause(ctx)
	closed := make(chan error, 1)
	context.AfterFunc(ctx, func() { closed <- CloseTUNDevice(device) })

	handle := func(ctx context.Context, network string, destination netip.AddrPort, client net.Conn) {
		defer client.Close()
		defer closeOnCancel(ctx, client)()
		if destination.Addr() == options.DNS && destination.Port() == 53 {
			dns.serveConn(ctx, "tcp", client, nil)
			return
		}

		if destination.Port() == 53 && slices.Contains(options.FallbackDNS, destination.Addr()) {
			dns.serveConn(ctx, network, client, func(ctx context.Context) (net.Conn, error) {
				return dial(ctx, network+"4", "", destination)
			})
			return
		}
		ctx = log.StartRouteTrace(ctx, "tun", generation)
		host, synthetic := dns.flowHost(destination.Addr())
		if synthetic && host == "" {
			log.RouteTracef(ctx, "stage=inbound result=unknown-synthetic-address")
			return
		}
		if log.RouteTraceEnabled(ctx) {
			log.RouteTracef(ctx, "stage=inbound captured=%s port=%d network=%s synthetic=%t",
				log.RouteTag(destination.Addr().String()), destination.Port(), network, synthetic)
		}
		dialCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		upstream, err := dial(dialCtx, network+"4", host, destination)
		cancel()
		if err != nil {
			return
		}
		defer upstream.Close()
		defer closeOnCancel(ctx, upstream)()

		if network == "tcp" {
			relay.TCP(client, upstream, client)
		} else {
			relayTUNUDP(client, upstream)
		}
	}
	runPlatformTUN(ctx, cancel, device, mtu, ready, options, dns, handle)
	cancel(nil)
	if err := <-closed; err != nil {
		return errors.Join(context.Cause(ctx), err)
	}
	return context.Cause(ctx)
}

const maxFlows = 256

type flowHandler func(context.Context, string, netip.AddrPort, net.Conn)

// Both backends finish setup before announcing readiness. Cancellation closes
// the device to unblock reads, then the backend drains its outstanding flows.
func readPackets(ctx context.Context, cancel context.CancelCauseFunc, device PacketDevice, ready func(), receive func([]byte) error) {
	if ready != nil && ctx.Err() == nil {
		ready()
	}
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, err := device.ReadPacket(buf)
		if err == nil && (n <= 0 || n > len(buf)) {
			err = fmt.Errorf("invalid packet size %d", n)
		}
		if err != nil {
			cancel(fmt.Errorf("read TUN packet: %w", err))
			return
		}
		if err := receive(buf[:n]); err != nil {
			cancel(err)
			return
		}
	}
}

func closeOnCancel(ctx context.Context, c io.Closer) func() bool {
	return context.AfterFunc(ctx, func() { _ = c.Close() })
}

func (dns *tunDNS) flowHost(ip netip.Addr) (string, bool) {
	if !dns.prefix.Contains(ip) {
		return "", false
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	return dns.hostByIP[ip], true
}

func relayTUNUDP(a, b net.Conn) {
	const idle = time.Minute
	refresh := func() {
		deadline := time.Now().Add(idle)
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
	}
	transfer := func(dst, src net.Conn) {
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
	refresh()
	var flows sync.WaitGroup
	flows.Go(func() { transfer(a, b) })
	transfer(b, a)
	flows.Wait()
}
