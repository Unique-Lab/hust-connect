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
	"time"

	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/policy"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var errInvalidPacketLength = errors.New("invalid packet length")

func (t *L3Tunnel) processIPV4(packet header.IPv4) error {
	if !packet.IsValid(len(packet)) {
		return errInvalidPacketLength
	}
	packet = packet[:packet.TotalLength()]
	more := packet.More()
	if packet.FragmentOffset() != 0 {
		route, ok := t.fragmentFor(packet, !more)
		if !ok {
			return nil // The first fragment holds the ports and the selected resource.
		}
		return t.writePacket(packet, route.meta, route.appID, route.nodeGroupID)
	}
	if more {
		t.fragmentFor(packet, true) // An IPv4 ID may be reused.
	}
	meta, err := buildPacketMeta(packet)
	if err != nil {
		return err
	}
	meta.key = connTrackKey(meta)
	protocol := protoName(meta.proto)
	port := int(meta.dstPort)
	if packet.TransportProtocol() == header.ICMPv4ProtocolNumber {
		port = -1
	}
	resource, ok := t.selectL3Resource(meta, protocol, port)
	if ok {
		if more && !t.rememberFragment(packet, fragmentRoute{meta: meta, appID: resource.AppID, nodeGroupID: resource.NodeGroupID}) {
			return nil
		}
		return t.writePacket(packet, meta, resource.AppID, resource.NodeGroupID)
	}

	if port != -1 {
		return fmt.Errorf("%s:%d, [%s]: %w", net.IP(packet.DestinationAddressSlice()), port, protocol, policy.ErrResourceNotFound)
	}
	return fmt.Errorf("%s, [%s]: %w", net.IP(packet.DestinationAddressSlice()), protocol, policy.ErrResourceNotFound)
}

func matchL3IPResource(index *policy.IPIndex, destination net.IP, protocol string, port int) (policy.IPResource, bool) {
	return index.MatchWhere(destination, protocol, port, func(resource policy.IPResource) bool {
		return protocol != "tcp" || resource.EnableTCPPrefL3
	})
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

func (t *L3Tunnel) fragmentFor(packet header.IPv4, remove bool) (fragmentRoute, bool) {
	t.fragmentMu.Lock()
	defer t.fragmentMu.Unlock()
	key := keyForFragment(packet)
	route, ok := t.fragments[key]
	if !ok {
		return fragmentRoute{}, false
	}
	valid := time.Now().Before(route.expires)
	if remove || !valid {
		delete(t.fragments, key)
	}
	return route, valid
}

func (t *L3Tunnel) rememberFragment(packet header.IPv4, route fragmentRoute) bool {
	t.fragmentMu.Lock()
	defer t.fragmentMu.Unlock()
	const maxDatagrams = 1024
	now := time.Now()
	if len(t.fragments) >= maxDatagrams {
		for key, entry := range t.fragments {
			if !now.Before(entry.expires) {
				delete(t.fragments, key)
			}
		}
		if len(t.fragments) >= maxDatagrams {
			return false
		}
	}
	if t.fragments == nil {
		t.fragments = make(map[fragmentKey]fragmentRoute)
	}
	route.expires = now.Add(30 * time.Second)
	t.fragments[keyForFragment(packet)] = route
	return true
}

func (t *L3Tunnel) writePacket(packet header.IPv4, meta packetMeta, appID, nodeGroupID string) error {
	conn, err := t.getConn(nodeGroupID)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil // The group is reconnecting in the background.
		}
		if isClosedConnErr(err) {
			log.Printf("Drop packet while l3-tunnel reconnects after connection failure: %v", err)
			return nil
		}
		return err
	}
	log.DebugPrintf("l3-tunnel send packet appID=%s group=%s len=%d", appID, nodeGroupID, len(packet))
	logPacket("send", packet)
	err = conn.WritePacket(meta, appID, nodeGroupID, packet)
	for retry := 0; retry < 1 && isClosedConnErr(err); retry++ {
		// If the cached tunnel conn was closed by network flaps, evict it and retry.
		log.Printf("Write packet failed with closed connection, evicting conn and retrying: %v", err)
		t.evictConn(nodeGroupID, conn)
		t.startReconnect(nodeGroupID)
		retryConn, retryErr := t.getConn(nodeGroupID)
		if retryErr != nil {
			if errors.Is(retryErr, context.DeadlineExceeded) {
				return nil
			}
			if isClosedConnErr(retryErr) {
				err = retryErr
				continue
			}
			return retryErr
		}
		conn = retryConn
		err = conn.WritePacket(meta, appID, nodeGroupID, packet)
	}
	if isAuthTimeoutErr(err) {
		log.Printf("Drop packet after conntrack authentication timed out: %v", err)
		return nil
	}
	if isClosedConnErr(err) {
		log.Printf("Drop packet while l3-tunnel reconnect remains unavailable: %v", err)
		t.evictConn(nodeGroupID, conn)
		t.startReconnect(nodeGroupID)
		return nil
	}
	return err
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

func isAuthTimeoutErr(err error) bool {
	return errors.Is(err, errL3TunnelAuthTimeout)
}

func buildPacketMeta(packet header.IPv4) (packetMeta, error) {
	if !packet.IsValid(len(packet)) || packet.FragmentOffset() != 0 {
		return packetMeta{}, errInvalidPacketLength
	}
	payload := packet.Payload()
	firstFragment := packet.More()
	if firstFragment && (len(payload) == 0 || len(payload)%8 != 0) {
		return packetMeta{}, errInvalidPacketLength
	}
	var srcPort, dstPort uint16
	switch packet.TransportProtocol() {
	case header.TCPProtocolNumber:
		tcp := header.TCP(payload)
		if !firstFragment && (len(tcp) < header.TCPMinimumSize || tcp.DataOffset() < header.TCPMinimumSize || int(tcp.DataOffset()) > len(tcp)) {
			return packetMeta{}, errInvalidPacketLength
		}
		srcPort, dstPort = tcp.SourcePort(), tcp.DestinationPort()
	case header.UDPProtocolNumber:
		udp := header.UDP(payload)
		if len(udp) < header.UDPMinimumSize || udp.Length() < header.UDPMinimumSize || (!firstFragment && int(udp.Length()) > len(udp)) {
			return packetMeta{}, errInvalidPacketLength
		}
		srcPort, dstPort = udp.SourcePort(), udp.DestinationPort()
	case header.ICMPv4ProtocolNumber:
		if len(payload) < 4 {
			return packetMeta{}, errInvalidPacketLength
		}
	default:
		return packetMeta{}, fmt.Errorf("protocol %d: %w", packet.TransportProtocol(), policy.ErrResourceNotFound)
	}

	return packetMeta{
		atype:   4,
		proto:   int(packet.TransportProtocol()),
		srcIP:   net.IP(packet.SourceAddressSlice()),
		dstIP:   net.IP(packet.DestinationAddressSlice()),
		srcPort: srcPort,
		dstPort: dstPort,
	}, nil
}

func logPacket(direction string, packet []byte) {
	if !log.DebugEnabled() {
		return
	}
	if len(packet) == 0 {
		log.DebugPrintf("l3-tunnel %s packet len=0", direction)
		return
	}

	version := header.IPVersion(packet)
	switch version {
	case header.IPv4Version:
		ipHeader := header.IPv4(packet)
		if !ipHeader.IsValid(len(ipHeader)) {
			log.DebugPrintf("l3-tunnel %s ipv4 invalid len=%d", direction, len(packet))
			return
		}
		src, dst := net.IP(ipHeader.SourceAddressSlice()), net.IP(ipHeader.DestinationAddressSlice())
		switch ipHeader.TransportProtocol() {
		case header.TCPProtocolNumber:
			payload := ipHeader.Payload()
			if len(payload) < header.TCPMinimumSize {
				log.DebugPrintf("l3-tunnel %s tcp %s -> %s len=%d invalid", direction, src, dst, len(packet))
				return
			}
			tcpHeader := header.TCP(payload)
			log.DebugPrintf("l3-tunnel %s tcp %s:%d -> %s:%d len=%d", direction, src, tcpHeader.SourcePort(), dst, tcpHeader.DestinationPort(), len(packet))
		case header.UDPProtocolNumber:
			payload := ipHeader.Payload()
			if len(payload) < header.UDPMinimumSize {
				log.DebugPrintf("l3-tunnel %s udp %s -> %s len=%d invalid", direction, src, dst, len(packet))
				return
			}
			udpHeader := header.UDP(payload)
			if int(udpHeader.Length()) > len(udpHeader) {
				log.DebugPrintf("l3-tunnel %s udp %s -> %s len=%d invalid", direction, src, dst, len(packet))
				return
			}
			log.DebugPrintf("l3-tunnel %s udp %s:%d -> %s:%d len=%d", direction, src, udpHeader.SourcePort(), dst, udpHeader.DestinationPort(), len(packet))
		case header.ICMPv4ProtocolNumber:
			log.DebugPrintf("l3-tunnel %s icmp %s -> %s len=%d", direction, src, dst, len(packet))
		default:
			log.DebugPrintf("l3-tunnel %s proto %d %s -> %s len=%d", direction, ipHeader.TransportProtocol(), src, dst, len(packet))
		}
	case header.IPv6Version:
		log.DebugPrintf("l3-tunnel %s ipv6 len=%d", direction, len(packet))
	default:
		log.DebugPrintf("l3-tunnel %s ipver %d len=%d", direction, version, len(packet))
	}
}
