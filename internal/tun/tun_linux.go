//go:build linux

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxAcceptRetries    = 8
	initialAcceptBackoff = 5 * time.Millisecond
	maxAcceptBackoff    = 500 * time.Millisecond
)

func isRetryableAcceptError(err error) bool {
	if errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// reflectTCP rewrites an IPv4 TCP packet by swapping source/destination IPv4
// addresses and replacing one port, updating the TCP checksum incrementally.
// Swapping the IPv4 addresses leaves both the IP checksum and TCP pseudo-header
// sum unchanged.
func reflectTCP(p []byte, local, remote net.IP, service, listener uint16) bool {
	if len(p) < 40 || p[0] != 0x45 || p[9] != 6 || int(binary.BigEndian.Uint16(p[2:])) != len(p) || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 ||
		!local.Equal(net.IP(p[12:16])) || !remote.Equal(net.IP(p[16:20])) {
		return false
	}
	if h := int(p[32]>>4) * 4; h < 20 || 20+h > len(p) {
		return false
	}
	offset, old, next := 22, service, listener
	if binary.BigEndian.Uint16(p[20:]) == listener {
		offset, old, next = 20, listener, service
	} else if binary.BigEndian.Uint16(p[22:]) != service {
		return false
	}
	sum := uint32(^binary.BigEndian.Uint16(p[36:])) + uint32(^old) + uint32(next)
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[36:], ^uint16(sum))
	binary.BigEndian.PutUint16(p[offset:], next)
	for i := 12; i < 16; i++ {
		p[i], p[i+4] = p[i+4], p[i]
	}
	return true
}

type tcpPort struct {
	*net.TCPListener
	service, port uint16
	used          uint64
	active        atomic.Int32
}

// runPlatformTUN routes IPv4 TCP traffic through kernel TCP listeners via
// address/port reflection and serves UDP/53 DNS directly via PacketDevice.
// No gVisor stack is linked on Linux.
func runPlatformTUN(ctx context.Context, cancel context.CancelCauseFunc, device PacketDevice, _ uint32, ready func(), options Options, resolver *tunDNS, handle flowHandler) {
	var writeMu sync.Mutex
	var udpPkt [28 + 512]byte
	writeDev := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := device.WritePacket(b)
		return err
	}
	writeUDPDNS := func(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) error {
		if len(payload) <= 512 {
			writeMu.Lock()
			defer writeMu.Unlock()
			dnsutil.WriteUDPIPv4Header(udpPkt[:28], srcIP, dstIP, srcPort, dstPort, len(payload))
			copy(udpPkt[28:], payload)
			_, err := device.WritePacket(udpPkt[:28+len(payload)])
			return err
		}
		return writeDev(dnsutil.EncodeUDPIPv4(srcIP, dstIP, srcPort, dstPort, payload))
	}
	writeUDPDNSReply := func(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, reply *dnsmessage.Message) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		payload := packDNSInto(udpPkt[28:28], reply, true)
		if len(payload) == 0 {
			return nil
		}
		if len(payload) > 512 {
			_, err := device.WritePacket(dnsutil.EncodeUDPIPv4(srcIP, dstIP, srcPort, dstPort, payload))
			return err
		}
		dnsutil.WriteUDPIPv4Header(udpPkt[:28], srcIP, dstIP, srcPort, dstPort, len(payload))
		_, err := device.WritePacket(udpPkt[:28+len(payload)])
		return err
	}

	local := options.LocalAddr
	if !local.Is4() || local.IsUnspecified() || local.IsMulticast() {
		cancel(fmt.Errorf("%w: Linux TUN requires a valid IPv4 local address", ErrConfig))
		return
	}
	var flows sync.WaitGroup
	ports, back := map[uint16]*tcpPort{}, map[uint16]*tcpPort{}
	var tick uint64
	slots := make(chan struct{}, maxFlows)
	var ifName string
	if named, ok := device.(interface{ InterfaceName() string }); ok {
		ifName = named.InterfaceName()
	}
	listen := func(local net.IP, service uint16) error {
		var lc net.ListenConfig
		if ifName != "" {
			lc.Control = func(_, _ string, raw syscall.RawConn) error {
				var bindErr error
				if err := raw.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), ifName) }); err != nil {
					return err
				}
				return bindErr
			}
		}
		ln, err := lc.Listen(ctx, "tcp4", net.JoinHostPort(local.String(), "0"))
		if err != nil {
			return err
		}
		sock := ln.(*net.TCPListener)

		port := uint16(sock.Addr().(*net.TCPAddr).Port)
		p := &tcpPort{TCPListener: sock, service: service, port: port}
		ports[service], back[port] = p, p
		flows.Go(func() {
			var retries int
			backoff := initialAcceptBackoff
			for {
				c, err := sock.AcceptTCP()
				if err != nil {
					if ctx.Err() != nil || p.active.Load() < 0 || errors.Is(err, net.ErrClosed) {
						return
					}
					if isRetryableAcceptError(err) && retries < maxAcceptRetries {
						retries++
						timer := time.NewTimer(backoff)
						select {
						case <-ctx.Done():
							timer.Stop()
							return
						case <-timer.C:
						}
						backoff = min(backoff*2, maxAcceptBackoff)
						continue
					}
					cancel(fmt.Errorf("accept TUN TCP port %d: %w", service, err))
					return
				}
				retries = 0
				backoff = initialAcceptBackoff
				dstAddr := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
				select {
				case slots <- struct{}{}:
					if p.active.Add(1) <= 0 {
						<-slots
						c.Close()
						return
					}
					flows.Go(func() {
						defer p.active.Add(-1)
						defer func() { <-slots }()
						handle(ctx, "tcp", netip.AddrPortFrom(dstAddr, service), c)
					})
				default:
					_ = c.Close()
				}
			}
		})
		return nil
	}

	readPackets(ctx, cancel, device, ready, func(b []byte) error {
		n := len(b)
		if n < 28 || b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:])) != n {
			return nil
		}
		srcIP, ok1 := netip.AddrFromSlice(b[12:16])
		dstIP, ok2 := netip.AddrFromSlice(b[16:20])
		if !ok1 || !ok2 {
			return nil
		}
		if srcIP != local {
			return nil
		}
		switch b[9] {
		case 17:
			_, _, srcPort, dstPort, payload, ok := dnsutil.DecodeUDPIPv4(b)
			if !ok || dstPort != 53 || (dstIP != options.DNS && !slices.Contains(options.FallbackDNS, dstIP)) {
				return nil
			}
			reply, host := dnsReply(payload)
			if reply == nil {
				return nil
			}
			sendUDP := func(data []byte) {
				if len(data) > 0 && ctx.Err() == nil {
					if err := writeUDPDNS(dstIP, srcIP, 53, srcPort, data); err != nil {
						cancel(err)
					}
				}
			}
			sendReply := func(r *dnsmessage.Message) {
				if r != nil && ctx.Err() == nil {
					if err := writeUDPDNSReply(dstIP, srcIP, 53, srcPort, r); err != nil {
						cancel(err)
					}
				}
			}
			isFallback := dstIP != options.DNS
			campus := !isFallback || (resolver.isCampusHost != nil && resolver.isCampusHost(host))
			if isFallback && len(reply.Questions) == 0 {
				sendReply(reply)
				return nil
			}
			if isFallback && !campus && resolver.forwardUDP != nil {
				resolver.mu.Lock()
				over := len(resolver.slots) >= maxDNSPerTUN-16
				var acquired bool
				if !over {
					acquired = resolver.limits(true, nil).acquire(nil)
				}
				resolver.mu.Unlock()
				if !acquired {
					reply.RCode = dnsmessage.RCodeServerFailure
					sendReply(reply)
					return nil
				}
				wire := bytes.Clone(payload)
				server := dstIP
				flows.Go(func() {
					defer resolver.limits(true, nil).release()
					data, err := dnsutil.Forward(ctx, func(ctx context.Context) (net.Conn, error) {
						return resolver.forwardUDP(ctx, server)
					}, wire, true)
					if err != nil {
						reply.RCode = dnsmessage.RCodeServerFailure
						sendReply(reply)
						return
					}
					sendUDP(data)
				})
				return nil
			}
			limits := resolver.limits(true, nil)
			if limits.acquire(nil) {
				flows.Go(func() {
					defer limits.release()
					sendReply(resolver.answerUDPMessage(ctx, reply, host))
				})
			}
		case 6:
			if n < 40 {
				return nil
			}
			srcPort, service := binary.BigEndian.Uint16(b[20:]), binary.BigEndian.Uint16(b[22:])
			p := ports[service]
			if reverse := back[srcPort]; reverse != nil {
				p = reverse
			} else if p == nil {
				if service == 0 || b[33]&0x12 != 2 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
					return nil
				}
				if len(ports) >= 128 {
					// Reserve the oldest idle port before closing it. Accept may race eviction.
					var oldest *tcpPort
					for _, candidate := range ports {
						if candidate.active.Load() == 0 && (oldest == nil || candidate.used < oldest.used) {
							oldest = candidate
						}
					}
					if oldest == nil || !oldest.active.CompareAndSwap(0, -1) {
						return nil
					}
					oldest.Close()
					delete(ports, oldest.service)
					delete(back, oldest.port)
				}
				if err := listen(local.AsSlice(), service); err != nil {
					return fmt.Errorf("listen TUN TCP port %d: %w", service, err)
				}
				p = ports[service]
			}
			tick++
			p.used = tick
			if !reflectTCP(b, net.IP(b[12:16]), net.IP(b[16:20]), p.service, p.port) {
				return nil
			}
			if err := writeDev(b); err != nil {
				return fmt.Errorf("write TUN packet: %w", err)
			}
		}
		return nil
	})
	for _, ln := range ports {
		_ = ln.Close()
	}
	flows.Wait()
}
