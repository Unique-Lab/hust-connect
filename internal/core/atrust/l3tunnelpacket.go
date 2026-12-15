// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var errInvalidPacketLength = errors.New("invalid packet length")

func (c *L3Conn) processIPV4(packet header.IPv4) error {
	t := c.l3Tunnel
	if !packet.IsValid(len(packet)) {
		return errInvalidPacketLength
	}
	packet = packet[:packet.TotalLength()]
	more := packet.More()
	if packet.FragmentOffset() != 0 {
		route, ok := c.fragmentFor(packet, !more)
		if !ok {
			return nil // The first fragment holds the ports and the selected resource.
		}
		return t.writePacket(packet, route.meta, route.appID, route.nodeGroupID)
	}
	if more {
		c.fragmentFor(packet, true) // An IPv4 ID may be reused.
	}
	parsed, err := parsePacket(packet)
	if err != nil {
		return err
	}
	meta := parsed.meta
	protocol := protoName(meta.proto)
	port := int(meta.dstPort)
	if packet.TransportProtocol() == header.ICMPv4ProtocolNumber {
		port = -1
	}
	resource, ok := c.selectL3Resource(meta, protocol, port)
	if ok {
		if more && !c.rememberFragment(packet, fragmentRoute{meta: meta, appID: resource.AppID, nodeGroupID: resource.NodeGroupID}) {
			return nil
		}
		return t.writePacketObserved(packet, meta, resource.AppID, resource.NodeGroupID, parsed.observation)
	}

	if port != -1 {
		return fmt.Errorf("%s:%d, [%s]: %w", net.IP(packet.DestinationAddressSlice()), port, protocol, ErrResourceNotFound)
	}
	return fmt.Errorf("%s, [%s]: %w", net.IP(packet.DestinationAddressSlice()), protocol, ErrResourceNotFound)
}

type fragmentKey struct {
	src, dst [4]byte
	id       uint16
	protocol byte
}

func keyForFragment(packet header.IPv4) fragmentKey {
	return fragmentKey{src: [4]byte(packet.SourceAddressSlice()), dst: [4]byte(packet.DestinationAddressSlice()), id: packet.ID(), protocol: packet.Protocol()}
}

type fragmentRoute struct {
	meta               packetMeta
	appID, nodeGroupID string
	expires            time.Time
}

func (c *L3Conn) fragmentFor(packet header.IPv4, remove bool) (fragmentRoute, bool) {
	c.fragmentMu.Lock()
	defer c.fragmentMu.Unlock()
	key := keyForFragment(packet)
	route, ok := c.fragments[key]
	if !ok {
		return fragmentRoute{}, false
	}
	valid := time.Now().Before(route.expires)
	if remove || !valid {
		delete(c.fragments, key)
	}
	return route, valid
}

func (c *L3Conn) rememberFragment(packet header.IPv4, route fragmentRoute) bool {
	c.fragmentMu.Lock()
	defer c.fragmentMu.Unlock()
	const maxDatagrams = 1024
	now := time.Now()
	if len(c.fragments) >= maxDatagrams {
		for key, entry := range c.fragments {
			if !now.Before(entry.expires) {
				delete(c.fragments, key)
			}
		}
		if len(c.fragments) >= maxDatagrams {
			return false
		}
	}
	if c.fragments == nil {
		c.fragments = make(map[fragmentKey]fragmentRoute)
	}
	route.expires = now.Add(30 * time.Second)
	c.fragments[keyForFragment(packet)] = route
	return true
}

type l3PacketDropReason uint8

const (
	l3DropConnectWait l3PacketDropReason = iota
	l3DropClosed
	l3DropAuthTimeout
	l3DropAuthQueueFull
	l3DropAuthExpired
	l3PacketDropReasonCount
)

type l3PacketDropCounters struct {
	totals      [l3PacketDropReasonCount]atomic.Uint64
	nextLogUnix atomic.Int64
}

func (d *l3PacketDropCounters) record(reason l3PacketDropReason) {
	d.totals[reason].Add(1)
	now := time.Now()
	next := d.nextLogUnix.Load()
	if now.UnixNano() < next || !d.nextLogUnix.CompareAndSwap(next, now.Add(30*time.Second).UnixNano()) {
		return
	}
	log.Warnf("tunnel", "L3 packet drops (session totals): connect_wait=%d closed=%d auth_timeout=%d auth_queue_full=%d auth_expired=%d",
		d.totals[l3DropConnectWait].Load(), d.totals[l3DropClosed].Load(),
		d.totals[l3DropAuthTimeout].Load(), d.totals[l3DropAuthQueueFull].Load(), d.totals[l3DropAuthExpired].Load())
}

func (t *DataPlane) writePacket(packet header.IPv4, meta packetMeta, appID, nodeGroupID string) error {
	var observation packetObservation
	if len(packet) != 0 && packet.FragmentOffset() == 0 {
		observation = observePacketHeader(packet)
	}
	return t.writePacketObserved(packet, meta, appID, nodeGroupID, observation)
}

func (t *DataPlane) writePacketObserved(packet header.IPv4, meta packetMeta, appID, nodeGroupID string, observation packetObservation) error {
	// Retry a failed write once after evicting the closed connection. A
	// transient loss is not a fatal link error to the stack (TCP can retry),
	// but every discarded outgoing packet here is explicitly accounted for.
	for range 2 {
		conn, err := t.getConn(nodeGroupID)
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			t.packetDrops.record(l3DropConnectWait)
			return nil // The group reconnects in the background.
		case isClosedConnErr(err):
			t.packetDrops.record(l3DropClosed)
			return nil
		case err != nil:
			return err
		}
		err = conn.writePacketObserved(meta, appID, packet, observation)
		switch {
		case isClosedConnErr(err):
			t.retireConn(nodeGroupID, conn)
		case errors.Is(err, errL3TunnelAuthTimeout):
			t.packetDrops.record(l3DropAuthTimeout)
			return nil
		case errors.Is(err, errPendingPacketCacheFull):
			t.packetDrops.record(l3DropAuthQueueFull)
			return nil
		default:
			return err
		}
	}
	t.packetDrops.record(l3DropClosed)
	return nil
}

func isClosedConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return strings.Contains(err.Error(), "use of closed network connection")
}

type parsedPacket struct {
	meta        packetMeta
	observation packetObservation
}

func buildPacketMeta(packet header.IPv4) (packetMeta, error) {
	parsed, err := parsePacket(packet)
	return parsed.meta, err
}

func parsePacket(packet header.IPv4) (parsedPacket, error) {
	if !packet.IsValid(len(packet)) || packet.FragmentOffset() != 0 {
		return parsedPacket{}, errInvalidPacketLength
	}
	payload := packet.Payload()
	firstFragment := packet.More()
	if firstFragment && (len(payload) == 0 || len(payload)%8 != 0) {
		return parsedPacket{}, errInvalidPacketLength
	}
	observation := packetObservation{valid: true, protocol: uint8(packet.TransportProtocol())}
	var srcPort, dstPort uint16
	switch observation.protocol {
	case uint8(header.TCPProtocolNumber):
		tcp := header.TCP(payload)
		if !firstFragment && (len(tcp) < header.TCPMinimumSize || tcp.DataOffset() < header.TCPMinimumSize || int(tcp.DataOffset()) > len(tcp)) {
			return parsedPacket{}, errInvalidPacketLength
		}
		srcPort, dstPort = tcp.SourcePort(), tcp.DestinationPort()
		if len(tcp) >= header.TCPMinimumSize {
			observation.tcpValid = true
			observation.tcpFlags = tcp.Flags()
			observation.tcpSeq = tcp.SequenceNumber()
			observation.tcpAck = tcp.AckNumber()
		}
	case uint8(header.UDPProtocolNumber):
		udp := header.UDP(payload)
		if len(udp) < header.UDPMinimumSize || udp.Length() < header.UDPMinimumSize || (!firstFragment && int(udp.Length()) > len(udp)) {
			return parsedPacket{}, errInvalidPacketLength
		}
		srcPort, dstPort = udp.SourcePort(), udp.DestinationPort()
	case uint8(header.ICMPv4ProtocolNumber):
		if len(payload) < 4 {
			return parsedPacket{}, errInvalidPacketLength
		}
	default:
		return parsedPacket{}, fmt.Errorf("protocol %d: %w", packet.TransportProtocol(), ErrResourceNotFound)
	}

	return parsedPacket{
		meta: packetMeta{
			proto:   observation.protocol,
			srcIP:   [4]byte(packet.SourceAddressSlice()),
			dstIP:   [4]byte(packet.DestinationAddressSlice()),
			srcPort: srcPort,
			dstPort: dstPort,
		},
		observation: observation,
	}, nil
}
