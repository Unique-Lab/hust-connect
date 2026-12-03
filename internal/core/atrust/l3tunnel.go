// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"log"
)

type tunnelIdentity struct {
	username, deviceID, connectionID string
	signKey                          [32]byte
}

// TransportSetup is the read-only gateway feed and initial transport settings.
type TransportSetup struct {
	ctx           context.Context
	snapshot      func() gatewaySnapshot
	rejectSession func(uint64, error)
	nodesChanged  <-chan struct{}
	vip           net.IP
	identity      tunnelIdentity
	zeroRTT       bool
	dialer        UnderlayDialer
	tunnelTLS     *tls.Config
}

// DataPlane owns TCP tunnel dialing, L3 connections, VIP and flow state.
type DataPlane struct {
	setup  TransportSetup
	cancel context.CancelFunc

	fragmentMu sync.Mutex
	fragments  map[fragmentKey]fragmentRoute
	flowRoutes sync.Map

	groups            map[string]*l3Group
	connsMu           sync.Mutex
	pendingBytes      atomic.Int64
	connect           func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error)
	reconnectInterval time.Duration

	// vipMu serializes address changes with L3 publication, node refresh and shutdown.
	// Take connsMu after vipMu, and release connsMu before calling the IP consumer.
	vipMu    sync.Mutex
	vip      net.IP
	applyVIP func(net.IP) error

	dataChan  chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
}

type l3Group struct {
	conn       *l3TunnelConn
	connecting *l3TunnelConnectCall
	manager    *conntrackMgr
}

type l3TunnelConnectCall struct {
	waitUntil time.Time
	done      chan struct{}
	conn      *l3TunnelConn
}

const (
	foregroundConnectWait    = 250 * time.Millisecond
	defaultReconnectInterval = 5 * time.Second
)

func NewDataPlane(setup *TransportSetup) *DataPlane {
	ctx, cancel := context.WithCancel(setup.ctx)
	t := &DataPlane{
		setup: *setup, cancel: cancel, vip: slices.Clone(setup.vip.To4()),
		dataChan: make(chan []byte, 4096), closeCh: make(chan struct{}),
	}
	t.setup.ctx = ctx
	t.connect = func(ctx context.Context, addr string, manager *conntrackMgr) (*l3TunnelConn, error) {
		info := clientInfo{
			sidProvider:  func() (sessionTicket, error) { return t.setup.snapshot().sessionSID() },
			deviceID:     t.setup.identity.deviceID,
			connectionID: t.setup.identity.connectionID,
		}
		return newL3TunnelConn(ctx, t.setup.dialer, t.setup.tunnelTLS, addr, info, t.setup.identity.signKey[:], manager)
	}
	go t.watchNodes()
	return t
}

func (t *DataPlane) IP() (net.IP, error) {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	if t.vip == nil {
		return nil, errors.New("IP not available")
	}
	return slices.Clone(t.vip), nil
}

func (t *DataPlane) updateVIPLocked(ips []net.IP) {
	for _, ip := range ips {
		ipv4 := ip.To4()
		if ipv4 == nil {
			continue
		}
		if t.vip.Equal(ipv4) {
			return
		}
		if t.applyVIP == nil {
			return
		}
		if err := t.applyVIP(slices.Clone(ipv4)); err != nil {
			log.Printf("Failed to apply updated l3-tunnel virtual IP %s: %v", ipv4, err)
			return
		}
		t.vip = slices.Clone(ipv4)
		log.Printf("Updated l3-tunnel virtual IP: %s", ipv4)
		return
	}
}

func (t *DataPlane) watchNodes() {
	for {
		select {
		case <-t.setup.ctx.Done():
			t.Close()
			return
		case <-t.closeCh:
			return
		case <-t.setup.nodesChanged:
			t.evictStaleConns()
		}
	}
}

func (t *DataPlane) Close() {
	t.closeOnce.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		t.vipMu.Lock()
		if t.closeCh != nil {
			close(t.closeCh)
		}
		t.connsMu.Lock()
		groups := t.groups
		t.groups = nil
		t.connsMu.Unlock()
		t.applyVIP = nil
		t.vipMu.Unlock()
		for _, group := range groups {
			if group.conn != nil {
				_ = group.conn.Close()
			}
			if group.manager != nil {
				group.manager.close()
			}
		}
	})
}

// groupLocked is called with connsMu held, after checking the tunnel is open.
func (t *DataPlane) groupLocked(id string) *l3Group {
	group := t.groups[id]
	if group == nil {
		if t.groups == nil {
			t.groups = make(map[string]*l3Group)
		}
		group = new(l3Group)
		t.groups[id] = group
	}
	return group
}

func (t *DataPlane) startConnectLocked(id string, group *l3Group, immediate bool) *l3TunnelConnectCall {
	call := &l3TunnelConnectCall{done: make(chan struct{}), waitUntil: time.Now().Add(foregroundConnectWait)}
	group.connecting = call
	if group.manager == nil {
		group.manager = newConntrackMgr()
		group.manager.pendingBytes = &t.pendingBytes
	}
	go t.connectWithRetry(id, call, group.manager, immediate)
	return call
}

func (t *DataPlane) getConn(nodeGroupID string) (*l3TunnelConn, error) {
	t.connsMu.Lock()
	select {
	case <-t.closeCh:
		t.connsMu.Unlock()
		return nil, net.ErrClosed
	default:
	}
	group := t.groupLocked(nodeGroupID)
	if conn := group.conn; conn != nil {
		t.connsMu.Unlock()
		return conn, nil
	}
	call := group.connecting
	if call == nil {
		call = t.startConnectLocked(nodeGroupID, group, true)
	}
	t.connsMu.Unlock()
	return t.waitConnectCall(call)
}

func (t *DataPlane) waitConnectCall(call *l3TunnelConnectCall) (*l3TunnelConn, error) {
	remaining := time.Until(call.waitUntil)
	if remaining <= 0 {
		return nil, context.DeadlineExceeded
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil, context.DeadlineExceeded
	case <-call.done:
		return call.conn, nil
	case <-t.closeCh:
		return nil, net.ErrClosed
	}
}

func (t *DataPlane) evictConn(nodeGroupID string, conn *l3TunnelConn) {
	t.connsMu.Lock()
	group := t.groups[nodeGroupID]
	removed := group != nil && group.conn == conn
	if removed {
		group.conn = nil
	}
	t.connsMu.Unlock()
	if removed {
		_ = conn.Close()
	}
}

func (t *DataPlane) evictStaleConns() {
	t.vipMu.Lock()
	t.connsMu.Lock()
	nodes := t.setup.snapshot().nodes
	var stale []*l3TunnelConn
	for id, group := range t.groups {
		addr := nodes.nodeForGroup(id)
		if group.conn != nil && addr != "" && group.conn.addr != addr {
			stale = append(stale, group.conn)
			group.conn = nil
		}
	}
	t.connsMu.Unlock()
	t.vipMu.Unlock()
	for _, conn := range stale {
		_ = conn.Close()
	}
}

func (t *DataPlane) forwardFromConn(nodeGroupID string, conn *l3TunnelConn) {
	defer func() {
		t.evictConn(nodeGroupID, conn)
		t.startReconnect(nodeGroupID)
	}()
	for {
		pkt, err := conn.ReadPacket()
		if err != nil {
			return
		}
		select {
		case t.dataChan <- pkt:
		case <-t.closeCh:
			return
		case <-conn.closeCh:
			return
		}
	}
}

func (t *DataPlane) startReconnect(nodeGroupID string) {
	if t.connect == nil {
		return
	}
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	select {
	case <-t.closeCh:
		return
	default:
	}
	group := t.groupLocked(nodeGroupID)
	if group.conn == nil && group.connecting == nil {
		t.startConnectLocked(nodeGroupID, group, false)
	}
}

func (t *DataPlane) connectWithRetry(nodeGroupID string, call *l3TunnelConnectCall, manager *conntrackMgr, immediate bool) {
	interval := t.reconnectInterval
	if interval <= 0 {
		interval = defaultReconnectInterval
	}
	for wait := !immediate; ; wait = true {
		if wait {
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-t.closeCh:
				timer.Stop()
				return
			case <-t.setup.ctx.Done():
				timer.Stop()
				return
			}
		}
		if t.setup.ctx.Err() != nil {
			return
		}
		select {
		case <-t.closeCh:
			return
		default:
		}
		addr := t.setup.snapshot().nodes.nodeForGroup(nodeGroupID)
		if addr == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(t.setup.ctx, 10*time.Second)
		conn, err := t.connect(ctx, addr, manager)
		cancel()
		if err != nil {
			var rejected *l3HandshakeRejection
			if errors.As(err, &rejected) && t.setup.rejectSession != nil && t.setup.ctx.Err() == nil &&
				t.setup.snapshot().nodes.nodeForGroup(nodeGroupID) == addr {
				t.setup.rejectSession(rejected.generation, err)
			}
			continue
		}
		conn.addr = addr
		if t.publishConn(nodeGroupID, call, conn) {
			t.forwardFromConn(nodeGroupID, conn)
			return
		}
		_ = conn.Close()
	}
}

func (t *DataPlane) publishConn(nodeGroupID string, call *l3TunnelConnectCall, conn *l3TunnelConn) bool {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	if t.setup.ctx.Err() != nil || t.setup.snapshot().nodes.nodeForGroup(nodeGroupID) != conn.addr {
		return false
	}
	t.connsMu.Lock()
	group := t.groups[nodeGroupID]
	t.connsMu.Unlock()
	if group == nil {
		return false
	}

	// Packets and subsequent VIP notifications may arrive as soon as the
	// connection starts. Apply the accepted handshake's VIP before exposing it.
	t.updateVIPLocked(conn.initialVIP)
	conn.initialVIP = nil
	t.connsMu.Lock()
	group.connecting, group.conn = nil, conn
	call.conn = conn
	if conn.ready != nil {
		conn.onVIP = func(ips []net.IP) { t.updateConnVIP(nodeGroupID, conn, ips) }
		conn.info.onSessionInvalid = func(generation uint64, err error) {
			if t.setup.rejectSession != nil && t.activeConn(nodeGroupID, conn) {
				t.setup.rejectSession(generation, err)
			}
		}
		close(conn.ready)
	}
	close(call.done)
	t.connsMu.Unlock()
	return true
}

func (t *DataPlane) updateConnVIP(nodeGroupID string, conn *l3TunnelConn, ips []net.IP) {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	if t.activeConn(nodeGroupID, conn) {
		t.updateVIPLocked(ips)
	}
}

func (t *DataPlane) activeConn(nodeGroupID string, conn *l3TunnelConn) bool {
	if t.setup.ctx.Err() != nil {
		return false
	}
	select {
	case <-conn.closeCh:
		return false
	default:
	}
	if addr := t.setup.snapshot().nodes.nodeForGroup(nodeGroupID); addr != "" && addr != conn.addr {
		return false
	}
	t.connsMu.Lock()
	group := t.groups[nodeGroupID]
	active := group != nil && group.conn == conn
	t.connsMu.Unlock()
	return active
}
