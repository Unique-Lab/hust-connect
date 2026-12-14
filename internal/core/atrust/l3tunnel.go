// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"gvisor.dev/gvisor/pkg/buffer"
)

type tunnelIdentity struct {
	username, deviceID, connectionID string
	signKey                          [32]byte
}

// TransportSetup is the read-only gateway feed and initial transport settings.
type TransportSetup struct {
	ctx             context.Context
	snapshot        func() gatewaySnapshot
	withSnapshot    func(func(gatewaySnapshot) bool) bool
	rejectSession   func(uint64, error)
	rejectHandshake func(generation uint64, group, addr string, err error)
	nodesChanged    <-chan struct{}
	vip             net.IP
	identity        tunnelIdentity
	zeroRTT         bool
	dialer          UnderlayDialer
	tunnelTLS       *tls.Config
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
	reconnectAttempts atomic.Uint64
	packetDrops       l3PacketDropCounters
	connect           func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error)
	reconnectInterval time.Duration

	// vipMu serializes address changes with L3 publication, node refresh and shutdown.
	// Publish in order vipMu -> Control publication lock -> connsMu -> manager.mu.
	// Release connsMu before calling the local IP consumer. Never wait on
	// flow sendMu or network I/O while holding these publication locks.
	vipMu    sync.Mutex
	vip      net.IP
	applyVIP func(net.IP) error

	dataChan chan *buffer.View
	workers  sync.WaitGroup
}

// UnavailableGroups reports L3 groups in use that have lost service.
// A first dial is pending until it fails. A live incumbent continues to
// serve during a node switch even when the replacement fails.
func (t *DataPlane) UnavailableGroups() int { return t.Stats().UnavailableGroups }

type TransportStats struct {
	UnavailableGroups int
	TrackedFlows      int // L3 conntrack entries, including idle flows until expiry.
	ReconnectAttempts uint64
}

// Stats follows publication lock order and never visits individual packets.
func (t *DataPlane) Stats() TransportStats {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	stats := TransportStats{ReconnectAttempts: t.reconnectAttempts.Load()}
	for _, g := range t.groups {
		if m := g.manager; m != nil {
			m.mu.Lock()
			stats.TrackedFlows += len(m.byKey)
			m.mu.Unlock()
		}
		if g.conn != nil && !isOpenL3Conn(g.conn) || g.conn == nil && g.unavailable {
			stats.UnavailableGroups++
		}
	}
	return stats
}

type l3Group struct {
	unavailable bool
	conn        *l3TunnelConn // active, not merely the currently preferred node
	connecting  *l3TunnelConnectCall
	manager     *conntrackMgr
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
		dataChan: make(chan *buffer.View, 4096), groups: make(map[string]*l3Group),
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
	t.workers.Go(t.watchNodes)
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

func (t *DataPlane) updateVIPLocked(ips []net.IP) error {
	for _, ip := range ips {
		ipv4 := ip.To4()
		if ipv4 == nil {
			continue
		}
		if t.vip.Equal(ipv4) {
			return nil
		}
		if t.applyVIP == nil {
			return errors.New("no consumer for updated L3 virtual IP")
		}
		if err := t.applyVIP(slices.Clone(ipv4)); err != nil {
			return fmt.Errorf("apply updated L3 virtual IP: %w", err)
		}
		t.vip = slices.Clone(ipv4)
		log.Infof("tunnel", "Updated l3-tunnel virtual IP: %s", ipv4)
		return nil
	}
	// An IPv6-only notification leaves the running IPv4 address unchanged.
	return nil
}

func (t *DataPlane) watchNodes() {
	for {
		select {
		case <-t.setup.ctx.Done():
			t.closeGroups()
			return
		case <-t.setup.nodesChanged:
			t.prepareNodeChanges()
		}
	}
}

// Close stops admission and waits for the node watcher, group dialers,
// and their connection loops. TCP connections returned to callers
// remain caller-owned. Only the node watcher tears down the groups.
func (t *DataPlane) Close() {
	t.cancel()
	t.workers.Wait()
	for {
		select {
		case packet := <-t.dataChan:
			packet.Release()
		default:
			return
		}
	}
}

// Taking connsMu after cancellation seals admission before the watcher exits.
func (t *DataPlane) closeGroups() {
	t.vipMu.Lock()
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
}

// groupLocked is called with connsMu held, after checking the tunnel is open.
func (t *DataPlane) groupLocked(id string) *l3Group {
	group := t.groups[id]
	if group == nil {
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
		group.manager.drops = &t.packetDrops
	}
	t.workers.Go(func() { t.connectWithRetry(id, call, group.manager, immediate) })
	return call
}

func (t *DataPlane) getConn(nodeGroupID string) (*l3TunnelConn, error) {
	t.connsMu.Lock()
	if t.setup.ctx.Err() != nil {
		t.connsMu.Unlock()
		return nil, net.ErrClosed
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
	case <-t.setup.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (t *DataPlane) evictConn(nodeGroupID string, conn *l3TunnelConn) {
	t.connsMu.Lock()
	group := t.groups[nodeGroupID]
	removed := group != nil && group.conn == conn
	if removed {
		if group.manager != nil {
			group.manager.advanceEpoch()
		}
		group.conn = nil
		group.unavailable = true
	}
	t.connsMu.Unlock()
	if removed {
		_ = conn.Close()
	}
}

// prepareNodeChanges starts at most one candidate per group. The incumbent
// continues forwarding until publication succeeds, not merely until a probe
// reports another address.
func (t *DataPlane) prepareNodeChanges() {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	if t.setup.ctx.Err() != nil {
		return
	}
	nodes := t.setup.snapshot().nodes
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	for id, group := range t.groups {
		if addr := nodes.nodeForGroup(id); addr != "" && group.conn != nil &&
			group.conn.addr != addr && group.connecting == nil {
			t.startConnectLocked(id, group, true)
		}
	}
}

// Serialize selection with notification handling so retiring a superseded
// candidate cannot lose a concurrent requested switch.
func (t *DataPlane) nextConnectAddress(id string, call *l3TunnelConnectCall) (string, bool) {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	addr := t.setup.snapshot().nodes.nodeForGroup(id)
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	group := t.groups[id]
	if group == nil || group.connecting != call {
		return "", false
	}
	if group.conn != nil && group.conn.addr == addr && isOpenL3Conn(group.conn) {
		group.connecting = nil
		return "", false
	}
	return addr, true
}

func isOpenL3Conn(conn *l3TunnelConn) bool {
	select {
	case <-conn.closeCh:
		return false
	default:
		return true
	}
}

func (t *DataPlane) hasOtherActiveConn(id, addr string) bool {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	g := t.groups[id]
	return g != nil && g.conn != nil && g.conn.addr != addr && isOpenL3Conn(g.conn)
}

func (t *DataPlane) startReconnect(nodeGroupID string) {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	if t.setup.ctx.Err() != nil {
		return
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
			t.connsMu.Lock()
			if g := t.groups[nodeGroupID]; g != nil && g.connecting == call && g.conn == nil {
				g.unavailable = true
			}
			t.connsMu.Unlock()
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-t.setup.ctx.Done():
				timer.Stop()
				return
			}
		}
		if t.setup.ctx.Err() != nil {
			return
		}
		// A disconnected group has no heartbeat to release its shared packet budget.
		if wait {
			manager.removeExpired(nil)
		}
		addr, proceed := t.nextConnectAddress(nodeGroupID, call)
		if !proceed {
			return
		}
		if addr == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(t.setup.ctx, 10*time.Second)
		if wait {
			t.reconnectAttempts.Add(1)
		}
		conn, err := t.connect(ctx, addr, manager)
		cancel()
		if err != nil {
			var rejected *l3HandshakeRejection
			if errors.As(err, &rejected) && t.setup.rejectHandshake != nil {
				t.vipMu.Lock()
				if t.setup.ctx.Err() == nil && !t.hasOtherActiveConn(nodeGroupID, addr) {
					t.setup.rejectHandshake(rejected.generation, nodeGroupID, addr, err)
				}
				t.vipMu.Unlock()
			}
			continue
		}
		conn.addr = addr
		if !t.publishConn(nodeGroupID, call, conn) {
			_ = conn.Close()
			continue
		}
		// Start protocol loops only for a published transport. Unselected
		// candidates never own workers, callbacks or a live conntrack epoch.
		t.runConn(nodeGroupID, conn)
		return
	}
}

func (t *DataPlane) runConn(nodeGroupID string, conn *l3TunnelConn) {
	var loops sync.WaitGroup
	if conn.reader != nil {
		conn.incoming = t.dataChan
		loops.Go(conn.authLoop)
		loops.Go(conn.heartbeatLoop)
		conn.readLoop()
	} else {
		<-conn.closeCh
	}
	t.evictConn(nodeGroupID, conn)
	t.startReconnect(nodeGroupID)
	loops.Wait()
}

func (t *DataPlane) publishConn(nodeGroupID string, call *l3TunnelConnectCall, conn *l3TunnelConn) bool {
	t.vipMu.Lock()
	var previous *l3TunnelConn
	defer func() {
		t.vipMu.Unlock()
		if previous != nil && previous != conn {
			_ = previous.Close()
		}
	}()
	publish := func(snapshot gatewaySnapshot) bool {
		if t.setup.ctx.Err() != nil || snapshot.nodes.nodeForGroup(nodeGroupID) != conn.addr ||
			(conn.sessionGeneration != 0 && snapshot.ticket.generation != conn.sessionGeneration) {
			return false
		}
		t.connsMu.Lock()
		group := t.groups[nodeGroupID]
		current := group != nil && group.connecting == call
		t.connsMu.Unlock()
		if !current {
			return false
		}

		// A connection remains unpublished until the stack accepted its
		// handshake VIP. The callback must not run under connsMu.
		if err := t.updateVIPLocked(conn.initialVIP); err != nil {
			log.Warnf("tunnel", "L3 tunnel not activated: %v", err)
			return false
		}
		if t.setup.ctx.Err() != nil {
			return false
		}
		conn.initialVIP = nil
		t.connsMu.Lock()
		defer t.connsMu.Unlock()
		previous = group.conn
		if group.manager != nil {
			conn.epoch = group.manager.advanceEpoch()
			conn.notifyAuth()
		}
		group.connecting, group.conn = nil, conn
		group.unavailable = false
		call.conn = conn
		conn.onVIP = func(ips []net.IP) { t.updateConnVIP(nodeGroupID, conn, ips) }
		conn.info.onSessionInvalid = func(generation uint64, err error) {
			t.vipMu.Lock()
			defer t.vipMu.Unlock()
			if t.setup.rejectSession != nil && t.activeConn(nodeGroupID, conn) {
				t.setup.rejectSession(generation, err)
			}
		}
		close(call.done)
		return true
	}
	return t.setup.withSnapshot(publish)
}

func (t *DataPlane) updateConnVIP(nodeGroupID string, conn *l3TunnelConn, ips []net.IP) {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	if t.activeConn(nodeGroupID, conn) {
		if err := t.updateVIPLocked(ips); err != nil {
			log.Warnf("tunnel", "L3 tunnel virtual IP update rejected: %v", err)
		}
	}
}

func (t *DataPlane) activeConn(nodeGroupID string, conn *l3TunnelConn) bool {
	if t.setup.ctx.Err() != nil || !isOpenL3Conn(conn) {
		return false
	}
	t.connsMu.Lock()
	group := t.groups[nodeGroupID]
	active := group != nil && group.conn == conn
	t.connsMu.Unlock()
	return active
}
