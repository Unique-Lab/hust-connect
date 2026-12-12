// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"container/list"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	defaultConntrackMaxEntries = 16384
	defaultPendingPacketLimit  = 1024
	maxPendingBytes            = 8 << 20
	maxPendingAge              = 120 * time.Second
	minImmediateRetryInterval  = time.Second
	tcpOutboundSynTTL          = 60 * time.Second
	tcpInboundSynTTL           = 120 * time.Second
	tcpSynAckTTL               = 60 * time.Second
	tcpResetTTL                = 90 * time.Second
	tcpInboundFirstClosedTTL   = 120 * time.Second
	tcpOutboundFirstClosedTTL  = 30 * time.Second
	tcpEstablishedTTL          = 6 * time.Hour
	udpConntrackTTL            = 120 * time.Second
	icmpConntrackTTL           = 30 * time.Second
	defaultConntrackTTL        = 60 * time.Second
)

const (
	tcpStateReset               = 0
	tcpStateInboundSyn          = 1
	tcpStateOutboundSyn         = 2
	tcpStateSynAck              = 3
	tcpStateEstablished         = 4
	tcpStateInboundFin          = 5
	tcpStateInboundFirstClosed  = 7
	tcpStateOutboundFin         = 9
	tcpStateOutboundFirstClosed = 10
)

var errConntrackEvicted = errors.New("l3-tunnel conntrack evicted")
var errPendingPacketCacheFull = errors.New("l3-tunnel pending packet cache full")

type pendingPacket struct {
	data   []byte
	queued time.Time
}

type conntrack struct {
	key                packetMeta
	authID             uint64
	connectToken       string
	appID              string
	authDone           bool
	authErr            error
	authStarted        bool
	authCached         bool
	authTimeouts       int
	authDeadline       time.Time
	authRetryAt        time.Time
	nextImmediateRetry time.Time
	sendMu             sync.Mutex
	pending            []pendingPacket
	pendingSize        int64
	expiresAt          time.Time
	tcpState           uint8
	tcpSeq             uint32
	tcpTTL             time.Duration
	lruElement         *list.Element
}

type conntrackMgr struct {
	mu           sync.Mutex
	nextAuthID   uint64
	epoch        uint64
	drops        *l3PacketDropCounters
	byKey        map[packetMeta]*conntrack
	byID         map[uint64]*conntrack
	lru          list.List
	pendingBytes *atomic.Int64
	now          func() time.Time
	closed       bool
}

func newConntrackMgr() *conntrackMgr {
	return &conntrackMgr{
		byKey:        make(map[packetMeta]*conntrack),
		byID:         make(map[uint64]*conntrack),
		pendingBytes: new(atomic.Int64),
		now:          time.Now,
	}
}

// advanceEpoch runs under DataPlane.connsMu. Every started request belongs
// to the current epoch. A replacement claims unfinished jobs on its first
// scan, preserving the queue, completed tokens and gateway backoff.
func (m *conntrackMgr) advanceEpoch() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.epoch++
	for _, ct := range m.byKey {
		if !ct.authDone {
			ct.authStarted = false
			ct.authDeadline = time.Time{}
		}
	}
	return m.epoch
}

func (m *conntrackMgr) getByID(authID uint64) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byID[authID]
}

func (m *conntrackMgr) getByAuthResponseIP(ip authIP) *conntrack {
	if ip.Atype != l3IPv4AddressType {
		return nil
	}
	src, srcErr := netip.ParseAddr(ip.SrcAddr)
	dst, dstErr := netip.ParseAddr(ip.DestAddr)
	if srcErr != nil || dstErr != nil || !src.Unmap().Is4() || !dst.Unmap().Is4() || src.Zone() != "" || dst.Zone() != "" {
		return nil
	}
	key := packetMeta{srcIP: src.As4(), dstIP: dst.As4(), srcPort: ip.SrcPort, dstPort: ip.DestPort, proto: ip.Protocol}
	m.mu.Lock()
	defer m.mu.Unlock()
	if ip.Protocol != 0 {
		if flow := m.byKey[key]; flow != nil && flow.authStarted {
			return flow
		}
		return nil
	}

	var match *conntrack
	for tuple, flow := range m.byKey {
		tuple.proto = 0
		if tuple != key || !flow.authCached {
			continue
		}
		if match != nil {
			return nil
		}
		match = flow
	}
	if match != nil && match.authStarted {
		return match
	}
	return nil
}

// Look up the flow and update its lifetime under one lock. An incoming
// packet can refresh an existing flow, but never create or replace one.
func (m *conntrackMgr) trackPacket(epoch uint64, key packetMeta, appID string, packet header.IPv4, incoming bool) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch != m.epoch || m.closed {
		return nil
	}
	ct := m.byKey[key]
	if incoming && ct == nil {
		return nil
	}
	now := m.now()
	if ct != nil && !incoming && (ct.appID != appID || !now.Before(ct.expiresAt)) {
		m.removeLocked(ct, errConntrackEvicted)
		ct = nil
	}
	if ct == nil {
		if len(m.byKey) >= defaultConntrackMaxEntries {
			m.removeLocked(m.lru.Front().Value.(*conntrack), errConntrackEvicted)
		}
		m.nextAuthID++
		ct = &conntrack{key: key, authID: m.nextAuthID, appID: appID, expiresAt: now.Add(defaultConntrackTTL)}
		ct.lruElement = m.lru.PushBack(ct)
		m.byKey[key] = ct
		m.byID[ct.authID] = ct
	} else {
		// Reverse traffic must not revive an expired pending queue.
		if incoming && len(ct.pending) != 0 && !now.Before(ct.expiresAt) {
			m.removeLocked(ct, errConntrackEvicted)
			return nil
		}
		m.lru.MoveToBack(ct.lruElement)
	}
	if len(packet) != 0 && packet.FragmentOffset() == 0 {
		ct.observePacket(packet, now, incoming)
	}
	return ct
}

func (ct *conntrack) observePacket(ipPacket header.IPv4, now time.Time, incoming bool) {
	switch ipPacket.TransportProtocol() {
	case header.TCPProtocolNumber:
		tcpPacket := header.TCP(ipPacket.Payload())
		if len(tcpPacket) < header.TCPMinimumSize {
			ct.expiresAt = now.Add(defaultConntrackTTL)
			return
		}
		ct.observeTCP(tcpPacket, incoming)
		ct.expiresAt = now.Add(ct.tcpTTL)
	case header.UDPProtocolNumber:
		ct.expiresAt = now.Add(udpConntrackTTL)
	case header.ICMPv4ProtocolNumber:
		ct.expiresAt = now.Add(icmpConntrackTTL)
	default:
		ct.expiresAt = now.Add(defaultConntrackTTL)
	}
}

func (ct *conntrack) observeTCP(packet header.TCP, incoming bool) {
	flags := packet.Flags()
	if flags&header.TCPFlagRst != 0 {
		ct.tcpState = tcpStateReset
		ct.tcpTTL = tcpResetTTL
		return
	}
	if ct.tcpTTL == 0 {
		ct.tcpTTL = defaultConntrackTTL
	}
	sequence := packet.SequenceNumber()
	acknowledgment := packet.AckNumber()

	switch ct.tcpState {
	case tcpStateReset:
		if flags&header.TCPFlagSyn == 0 {
			return
		}
		ct.tcpSeq = sequence
		if incoming {
			ct.tcpState = tcpStateInboundSyn
			ct.tcpTTL = tcpInboundSynTTL
		} else {
			ct.tcpState = tcpStateOutboundSyn
			ct.tcpTTL = tcpOutboundSynTTL
		}
	case tcpStateInboundSyn:
		if incoming || flags&header.TCPFlagSyn == 0 {
			return
		}
		if flags&header.TCPFlagAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		ct.tcpState = tcpStateSynAck
		ct.tcpSeq = sequence
		ct.tcpTTL = tcpSynAckTTL
	case tcpStateOutboundSyn:
		if incoming && flags&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn|header.TCPFlagAck && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateSynAck
			ct.tcpSeq = sequence
			ct.tcpTTL = tcpSynAckTTL
		}
	case tcpStateSynAck:
		if !incoming && flags&header.TCPFlagAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		fallthrough
	case tcpStateEstablished:
		if flags&header.TCPFlagFin != 0 {
			if incoming {
				ct.tcpState = tcpStateInboundFin
			} else {
				ct.tcpState = tcpStateOutboundFin
			}
		}
	case tcpStateInboundFin:
		if !incoming && flags&header.TCPFlagFin != 0 {
			ct.tcpState = tcpStateInboundFirstClosed
			ct.tcpTTL = tcpInboundFirstClosedTTL
		}
	case tcpStateOutboundFin:
		if incoming && flags&header.TCPFlagFin != 0 {
			ct.tcpState = tcpStateOutboundFirstClosed
			ct.tcpTTL = tcpOutboundFirstClosedTTL
		}
	}
}

// inFlightLocked rejects stale and duplicate replies, including late write
// completions after the gateway has already requested a retry.
func (m *conntrackMgr) inFlightLocked(epoch, authID uint64) *conntrack {
	ct := m.byID[authID]
	if epoch != m.epoch || ct == nil || !ct.authStarted || ct.authDone {
		return nil
	}
	return ct
}

func (m *conntrackMgr) completeAuth(epoch, authID uint64, token string, err error) []pendingPacket {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.inFlightLocked(epoch, authID)
	if ct == nil {
		return nil
	}
	now := m.now()
	if !now.Before(ct.expiresAt) {
		m.removeLocked(ct, errConntrackEvicted)
		return nil
	}
	m.trimPendingLocked(ct, now)
	packets := ct.pending
	m.clearPendingLocked(ct)
	ct.authDeadline = time.Time{}
	if token != "" {
		ct.connectToken = token
	}
	ct.authErr = err
	ct.authDone = true
	if err != nil {
		m.removeIndexesLocked(ct)
		return nil
	}
	return packets
}

func (m *conntrackMgr) cachePacket(epoch uint64, ct *conntrack, packet []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch != m.epoch {
		return net.ErrClosed
	}
	if ct.authDone {
		return ct.authErr
	}
	if m.byKey[ct.key] != ct {
		return errConntrackEvicted
	}
	now := m.now()
	m.trimPendingLocked(ct, now)
	if len(ct.pending) >= defaultPendingPacketLimit {
		return errPendingPacketCacheFull
	}
	size := int64(len(packet))
	if m.pendingBytes.Add(size) > maxPendingBytes {
		m.pendingBytes.Add(-size)
		return errPendingPacketCacheFull
	}
	ct.pendingSize += size
	ct.authCached = true
	// The stack releases its packet when Write returns, before auth can finish.
	ct.pending = append(ct.pending, pendingPacket{data: bytes.Clone(packet), queued: now})
	return nil
}

func (m *conntrackMgr) authResult(epoch uint64, ct *conntrack) (string, error, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch != m.epoch || m.closed {
		return "", net.ErrClosed, true
	}
	return ct.connectToken, ct.authErr, ct.authDone
}

func (m *conntrackMgr) nextAuthBatch(epoch uint64, limit int) ([]*conntrack, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch != m.epoch {
		return nil, false
	}
	var jobs []*conntrack
	now := m.now()
	for element := m.lru.Front(); element != nil; {
		ct := element.Value.(*conntrack)
		element = element.Next()
		if len(ct.pending) == 0 {
			continue
		}
		if !now.Before(ct.expiresAt) {
			m.removeLocked(ct, errConntrackEvicted)
			continue
		}
		m.trimPendingLocked(ct, now)
		if len(ct.pending) == 0 || ct.authStarted || now.Before(ct.authRetryAt) {
			continue
		}
		if len(jobs) >= limit {
			return jobs, true
		}
		ct.authStarted = true
		if jobs == nil {
			jobs = make([]*conntrack, 0, limit)
		}
		jobs = append(jobs, ct)
	}
	return jobs, false
}

func (m *conntrackMgr) markAuthSent(epoch, authID uint64, deadline time.Time) {
	m.mu.Lock()
	if ct := m.inFlightLocked(epoch, authID); ct != nil {
		ct.authDeadline = deadline
	}
	m.mu.Unlock()
}

func (m *conntrackMgr) expireAuth(epoch uint64, now time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if epoch != m.epoch {
		return
	}
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		if !ct.authDeadline.IsZero() && !now.Before(ct.authDeadline) {
			ct.authTimeouts++
			if ct.authTimeouts < defaultAuthMaxAttempts {
				ct.authStarted = false
				ct.authDeadline = time.Time{}
				ct.authRetryAt = now
			} else {
				m.removeLocked(ct, err)
			}
		}
		element = next
	}
}

func (m *conntrackMgr) retryAuth(epoch, authID uint64, delay time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.inFlightLocked(epoch, authID)
	if ct == nil {
		return false
	}
	ct.authStarted = false
	ct.authDeadline = time.Time{}
	now := m.now()
	ct.authRetryAt = now.Add(delay)
	if delay == 0 {
		// Honor the first 0x84 immediately. Repeated replies cannot
		// create a write/read spin even if new packets keep arriving.
		if ct.authRetryAt.Before(ct.nextImmediateRetry) {
			ct.authRetryAt = ct.nextImmediateRetry
		}
		ct.nextImmediateRetry = ct.authRetryAt.Add(minImmediateRetryInterval)
	}
	return true
}

// A nil owner denotes the group reconnect worker, which runs even when
// no connection is available to perform heartbeat maintenance.
func (m *conntrackMgr) removeExpired(owner *l3TunnelConn) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if owner != nil && owner.epoch != m.epoch {
		return
	}
	now := m.now()
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		if !now.Before(ct.expiresAt) {
			m.removeLocked(ct, errConntrackEvicted)
		} else {
			m.trimPendingLocked(ct, now)
		}
		element = next
	}
}

// Queues are FIFO. Clear references before slicing so the backing array
// cannot retain packet buffers after their shared budget has been returned.
func (m *conntrackMgr) trimPendingLocked(ct *conntrack, now time.Time) {
	for len(ct.pending) > 0 && m.expiredPacket(ct.pending[0], now) {
		size := int64(len(ct.pending[0].data))
		ct.pending[0] = pendingPacket{}
		ct.pending = ct.pending[1:]
		ct.pendingSize -= size
		m.pendingBytes.Add(-size)
	}
}

func (m *conntrackMgr) expiredPacket(packet pendingPacket, now time.Time) bool {
	if now.Sub(packet.queued) < maxPendingAge {
		return false
	}
	if m.drops != nil {
		m.drops.totals[l3DropAuthExpired].Add(1)
	}
	return true
}

func (m *conntrackMgr) clearPendingLocked(ct *conntrack) {
	m.pendingBytes.Add(-ct.pendingSize)
	ct.pendingSize = 0
	ct.pending = nil
}

func (m *conntrackMgr) removeLocked(ct *conntrack, err error) {
	m.removeIndexesLocked(ct)
	m.clearPendingLocked(ct)
	if !ct.authDone {
		ct.authErr = err
		ct.authDone = true
	}
}

func (m *conntrackMgr) removeIndexesLocked(ct *conntrack) {
	if m.byKey[ct.key] == ct {
		delete(m.byKey, ct.key)
	}
	if m.byID[ct.authID] == ct {
		delete(m.byID, ct.authID)
	}
	if ct.lruElement != nil {
		m.lru.Remove(ct.lruElement)
		ct.lruElement = nil
	}
}

func (m *conntrackMgr) close() {
	m.mu.Lock()
	m.closed = true
	for _, ct := range m.byKey {
		m.removeLocked(ct, net.ErrClosed)
	}
	m.mu.Unlock()
}
