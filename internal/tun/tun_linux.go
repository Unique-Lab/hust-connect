//go:build linux && !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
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

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
)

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
func runPlatformTUN(ctx context.Context, device PacketDevice, _ uint32, ready func(), dns netip.Addr, fallbackDNS []netip.Addr, resolver *tunDNS, handle func(context.Context, string, netip.AddrPort, net.Conn)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	deviceClosed := make(chan error, 1)
	context.AfterFunc(ctx, func() {
		deviceClosed <- CloseTUNDevice(device)
	})
	var writeMu sync.Mutex
	writeDev := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := device.WritePacket(b)
		return err
	}

	var local netip.Addr
	const maxFlows = 256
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
			for {
				c, err := sock.AcceptTCP()
				if err != nil {
					return
				}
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
						defer func() { <-slots; _ = c.Close() }()
						defer closeOnCancel(ctx, c)()
						handle(ctx, "tcp", netip.AddrPortFrom(dstAddr, service), c)
					})
				default:
					_ = c.Close()
				}
			}
		})
		return nil
	}

	if ready != nil && ctx.Err() == nil {
		ready()
	}

	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, err := device.ReadPacket(buf)
		if err != nil {
			cancel(fmt.Errorf("read TUN packet: %w", err))
			break
		}
		b := buf[:n]
		if n < 28 || b[0] != 0x45 || int(binary.BigEndian.Uint16(b[2:])) != n {
			continue
		}
		srcIP, ok1 := netip.AddrFromSlice(b[12:16])
		dstIP, ok2 := netip.AddrFromSlice(b[16:20])
		if !ok1 || !ok2 {
			continue
		}
		if !local.IsValid() {
			local = srcIP
		}
		if srcIP != local {
			continue
		}
		switch b[9] {
		case 17:
			_, _, srcPort, dstPort, payload, ok := dnsutil.DecodeUDPIPv4(b)
			if !ok || dstPort != 53 || (dstIP != dns && !slices.Contains(fallbackDNS, dstIP)) {
				continue
			}
			select {
			case resolver.slots <- struct{}{}:
				reply, host := dnsReply(payload)
				flows.Go(func() {
					defer func() { <-resolver.slots }()
					if data := resolver.answer(ctx, reply, host, true); len(data) > 0 && ctx.Err() == nil {
						if err := writeDev(dnsutil.EncodeUDPIPv4(dstIP, srcIP, 53, srcPort, data)); err != nil {
							cancel(err)
						}
					}
				})
			default:
			}
		case 6:
			if n < 40 {
				continue
			}
			srcPort, service := binary.BigEndian.Uint16(b[20:]), binary.BigEndian.Uint16(b[22:])
			p := ports[service]
			if reverse := back[srcPort]; reverse != nil {
				p = reverse
			} else if p == nil {
				if service == 0 || b[33]&0x12 != 2 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
					continue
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
						continue
					}
					oldest.Close()
					delete(ports, oldest.service)
					delete(back, oldest.port)
				}
				if err := listen(local.AsSlice(), service); err != nil {
					cancel(fmt.Errorf("listen TUN TCP port %d: %w", service, err))
					break
				}
				p = ports[service]
			}
			tick++
			p.used = tick
			if !reflectTCP(b, net.IP(b[12:16]), net.IP(b[16:20]), p.service, p.port) {
				continue
			}
			if err := writeDev(b); err != nil {
				cancel(fmt.Errorf("write TUN packet: %w", err))
				break
			}
		}
	}

	closeErr := <-deviceClosed
	for _, ln := range ports {
		_ = ln.Close()
	}
	flows.Wait()
	return errors.Join(context.Cause(ctx), closeErr)
}
