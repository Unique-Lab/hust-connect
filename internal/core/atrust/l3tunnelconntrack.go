// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"container/list"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	defaultConntrackMaxEntries = 16384
	defaultPendingPacketLimit  = 1024
	maxPendingBytes            = 8 << 20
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

type conntrackAuthJob struct {
	conntrack *conntrack
	meta      packetMeta
}

type conntrack struct {
	key          string
	authID       uint64
	connectToken string
	appID        string
	nodeGroupID  string
	authCh       chan struct{}
	authErr      error
	authStarted  uint32
	authTimeouts int
	authMeta     packetMeta
	authDeadline time.Time
	authRetryAt  time.Time
	sendMu       sync.Mutex
	pending      [][]byte
	pendingSize  int64
	lastSeen     time.Time
	expiresAt    time.Time
	tcpState     uint8
	tcpSeq       uint32
	tcpTTL       time.Duration
	lruElement   *list.Element
}

type conntrackMgr struct {
	mu           sync.Mutex
	nextAuthID   uint64
	byKey        map[string]*conntrack
	byID         map[uint64]*conntrack
	lru          list.List
	ttl          time.Duration
	maxEntries   int
	pendingBytes *atomic.Int64
	now          func() time.Time
	closed       bool
}

func newConntrackMgr() *conntrackMgr {
	return &conntrackMgr{
		byKey:        make(map[string]*conntrack),
		byID:         make(map[uint64]*conntrack),
		maxEntries:   defaultConntrackMaxEntries,
		pendingBytes: new(atomic.Int64),
		now:          time.Now,
	}
}

func (m *conntrackMgr) getByKey(key string) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byKey[key]
}

func (m *conntrackMgr) getByID(authID uint64) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byID[authID]
}

func (m *conntrackMgr) getByAuthResponseIP(ip authIP) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	src, dst := net.ParseIP(ip.SrcAddr), net.ParseIP(ip.DestAddr)
	if src == nil || dst == nil {
		return nil
	}
	var match *conntrack
	for _, ct := range m.byKey {
		meta := ct.authMeta
		if ip.Protocol != 0 && meta.proto != ip.Protocol {
			continue
		}
		if authIPType(meta.atype) == ip.Atype && meta.srcPort == ip.SrcPort && meta.dstPort == ip.DestPort &&
			meta.srcIP.Equal(src) && meta.dstIP.Equal(dst) {
			if match != nil {
				return nil
			}
			match = ct
		}
	}
	if match != nil && match.authStarted != 0 {
		return match
	}
	return nil
}

func (m *conntrackMgr) getOrCreate(key, appID, nodeGroupID string) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if ct := m.byKey[key]; ct != nil {
		if !m.expired(ct, now) && ct.appID == appID && ct.nodeGroupID == nodeGroupID {
			ct.lastSeen = now
			m.lru.MoveToBack(ct.lruElement)
			return ct
		}
		m.removeLocked(ct, errConntrackEvicted)
	}
	m.nextAuthID++
	ct := &conntrack{
		key:         key,
		authID:      m.nextAuthID,
		appID:       appID,
		nodeGroupID: nodeGroupID,
		authCh:      make(chan struct{}),
		lastSeen:    now,
		expiresAt:   now.Add(defaultConntrackTTL),
	}
	if m.closed {
		ct.authErr = net.ErrClosed
		close(ct.authCh)
		return ct
	}
	if len(m.byKey) >= m.maxEntries {
		m.removeOldestLocked()
	}
	ct.lruElement = m.lru.PushBack(ct)
	m.byKey[key] = ct
	m.byID[ct.authID] = ct
	return ct
}

func (m *conntrackMgr) observePacket(key string, packet []byte, incoming bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byKey[key]
	if ct == nil {
		return false
	}
	now := m.now()
	ct.lastSeen = now
	m.lru.MoveToBack(ct.lruElement)
	ipPacket := header.IPv4(packet)
	if !ipPacket.IsValid(len(ipPacket)) {
		ct.expiresAt = now.Add(defaultConntrackTTL)
		return true
	}
	if ipPacket.FragmentOffset() != 0 {
		return true
	}
	switch ipPacket.TransportProtocol() {
	case header.TCPProtocolNumber:
		tcpPacket := header.TCP(ipPacket.Payload())
		if len(tcpPacket) < header.TCPMinimumSize {
			ct.expiresAt = now.Add(defaultConntrackTTL)
			return true
		}
		direction := 0
		if incoming {
			direction = 1
		}
		ct.observeTCP(tcpPacket, direction)
		ct.expiresAt = now.Add(ct.tcpTTL)
	case header.UDPProtocolNumber:
		ct.expiresAt = now.Add(udpConntrackTTL)
	case header.ICMPv4ProtocolNumber:
		ct.expiresAt = now.Add(icmpConntrackTTL)
	default:
		ct.expiresAt = now.Add(defaultConntrackTTL)
	}
	return true
}

func (ct *conntrack) observeTCP(packet header.TCP, direction int) {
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
		if direction == 1 {
			ct.tcpState = tcpStateInboundSyn
			ct.tcpTTL = tcpInboundSynTTL
		} else {
			ct.tcpState = tcpStateOutboundSyn
			ct.tcpTTL = tcpOutboundSynTTL
		}
	case tcpStateInboundSyn:
		if direction != 0 || flags&header.TCPFlagSyn == 0 {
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
		if direction == 1 && flags&(header.TCPFlagSyn|header.TCPFlagAck) == header.TCPFlagSyn|header.TCPFlagAck && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateSynAck
			ct.tcpSeq = sequence
			ct.tcpTTL = tcpSynAckTTL
		}
	case tcpStateSynAck:
		if direction == 0 && flags&header.TCPFlagAck != 0 && acknowledgment == ct.tcpSeq+1 {
			ct.tcpState = tcpStateEstablished
			ct.tcpTTL = tcpEstablishedTTL
			return
		}
		ct.observeTCPFin(flags, direction)
	case tcpStateEstablished:
		ct.observeTCPFin(flags, direction)
	case tcpStateInboundFin:
		if direction == 0 && flags&header.TCPFlagFin != 0 {
			ct.tcpState = tcpStateInboundFirstClosed
			ct.tcpTTL = tcpInboundFirstClosedTTL
		}
	case tcpStateOutboundFin:
		if direction == 1 && flags&header.TCPFlagFin != 0 {
			ct.tcpState = tcpStateOutboundFirstClosed
			ct.tcpTTL = tcpOutboundFirstClosedTTL
		}
	}
}

func (ct *conntrack) observeTCPFin(flags header.TCPFlags, direction int) {
	if flags&header.TCPFlagFin == 0 {
		return
	}
	if direction == 1 {
		ct.tcpState = tcpStateInboundFin
	} else {
		ct.tcpState = tcpStateOutboundFin
	}
}

func (m *conntrackMgr) completeAuth(authID uint64, token string, err error) (*conntrack, [][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byID[authID]
	if ct == nil {
		return nil, nil
	}
	select {
	case <-ct.authCh:
		return nil, nil
	default:
	}
	packets := ct.pending
	m.clearPendingLocked(ct)
	ct.authDeadline = time.Time{}
	if token != "" {
		ct.connectToken = token
	}
	ct.authErr = err
	close(ct.authCh)
	if err != nil {
		m.removeIndexesLocked(ct)
		return ct, nil
	}
	return ct, packets
}

func (m *conntrackMgr) cachePacket(ct *conntrack, meta packetMeta, packet []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byKey[ct.key] != ct {
		select {
		case <-ct.authCh:
			return false, ct.authErr
		default:
			return false, errConntrackEvicted
		}
	}
	select {
	case <-ct.authCh:
		return false, ct.authErr
	default:
	}
	if len(ct.pending) >= defaultPendingPacketLimit {
		return false, errPendingPacketCacheFull
	}
	size := int64(len(packet))
	if m.pendingBytes.Add(size) > maxPendingBytes {
		m.pendingBytes.Add(-size)
		return false, errPendingPacketCacheFull
	}
	ct.pendingSize += size
	if len(ct.pending) == 0 {
		meta.srcIP = append(net.IP(nil), meta.srcIP...)
		meta.dstIP = append(net.IP(nil), meta.dstIP...)
		ct.authMeta = meta
	}
	copyOfPacket := append([]byte(nil), packet...)
	ct.pending = append(ct.pending, copyOfPacket)
	return true, nil
}

func (m *conntrackMgr) authResult(ct *conntrack) (string, error, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-ct.authCh:
		return ct.connectToken, ct.authErr, true
	default:
		return "", nil, false
	}
}

func (m *conntrackMgr) nextAuthBatch(limit int) ([]conntrackAuthJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	jobs := make([]conntrackAuthJob, 0, limit)
	more := false
	for element := m.lru.Front(); element != nil; element = element.Next() {
		ct := element.Value.(*conntrack)
		if ct.authStarted != 0 || len(ct.pending) == 0 || m.now().Before(ct.authRetryAt) {
			continue
		}
		if len(jobs) >= limit {
			more = true
			break
		}
		ct.authStarted = 1
		jobs = append(jobs, conntrackAuthJob{conntrack: ct, meta: ct.authMeta})
	}
	return jobs, more
}

func (m *conntrackMgr) markAuthSent(authID uint64, deadline time.Time) {
	m.mu.Lock()
	if ct := m.byID[authID]; ct != nil {
		select {
		case <-ct.authCh:
		default:
			ct.authDeadline = deadline
		}
	}
	m.mu.Unlock()
}

func (m *conntrackMgr) expireAuth(now time.Time, err error) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	expired := 0
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		if !ct.authDeadline.IsZero() && !now.Before(ct.authDeadline) {
			ct.authTimeouts++
			if ct.authTimeouts < defaultAuthMaxAttempts {
				ct.authStarted = 0
				ct.authDeadline = time.Time{}
				ct.authRetryAt = now
			} else {
				m.removeLocked(ct, err)
				expired++
			}
		}
		element = next
	}
	return expired
}

func (m *conntrackMgr) retryAuth(authID uint64, delay time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ct := m.byID[authID]
	if ct == nil {
		return false
	}
	select {
	case <-ct.authCh:
		return false
	default:
	}
	ct.authStarted = 0
	ct.authDeadline = time.Time{}
	ct.authRetryAt = m.now().Add(delay)
	return true
}

func (m *conntrackMgr) remove(key string) {
	m.mu.Lock()
	if ct := m.byKey[key]; ct != nil {
		m.removeLocked(ct, errConntrackEvicted)
	}
	m.mu.Unlock()
}

func (m *conntrackMgr) removeExpired() {
	m.mu.Lock()
	m.removeExpiredLocked(m.now())
	m.mu.Unlock()
}

func (m *conntrackMgr) removeExpiredLocked(now time.Time) {
	for element := m.lru.Front(); element != nil; {
		next := element.Next()
		ct := element.Value.(*conntrack)
		if m.expired(ct, now) {
			m.removeLocked(ct, errConntrackEvicted)
		}
		element = next
	}
}

func (m *conntrackMgr) expired(ct *conntrack, now time.Time) bool {
	if m.ttl > 0 {
		return !now.Before(ct.lastSeen.Add(m.ttl))
	}
	return !now.Before(ct.expiresAt)
}

func (m *conntrackMgr) clearPendingLocked(ct *conntrack) {
	m.pendingBytes.Add(-ct.pendingSize)
	ct.pendingSize = 0
	ct.pending = nil
}

func (m *conntrackMgr) removeOldestLocked() {
	if element := m.lru.Front(); element != nil {
		m.removeLocked(element.Value.(*conntrack), errConntrackEvicted)
	}
}

func (m *conntrackMgr) removeLocked(ct *conntrack, err error) {
	m.removeIndexesLocked(ct)
	m.clearPendingLocked(ct)
	select {
	case <-ct.authCh:
	default:
		ct.authErr = err
		close(ct.authCh)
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
