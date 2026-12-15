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
	gateway      gatewaySnapshot
	updates      <-chan gatewaySnapshot
	nodesChanged <-chan struct{}
	vip          net.IP
	identity     tunnelIdentity
	zeroRTT      bool
	dialer       UnderlayDialer
	tunnelTLS    *tls.Config
}

// activeConnMap is a read-only snapshot for established L3 groups. Mutations
// publish a new map under connsMu; getConn avoids the lock on its fast path.
type activeConnMap map[string]*l3TunnelConn

// DataPlane owns TCP tunnel dialing, L3 connections, VIP and flow state.
type DataPlane struct {
	ctx       context.Context
	setup     TransportSetup
	cancel    context.CancelCauseFunc
	gatewayMu sync.Mutex

	groups             map[string]*l3Group
	connsMu            sync.Mutex
	activeConnSnapshot atomic.Pointer[activeConnMap]
	pendingBytes       atomic.Int64
	reconnectAttempts  atomic.Uint64
	packetDrops        l3PacketDropCounters
	connect            func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error)
	reconnectInterval  time.Duration

	// vipMu serializes address changes with L3 publication, node refresh and shutdown.
	// Publish in order vipMu -> connsMu -> manager.mu.
	// Release connsMu before calling the local IP consumer. Never wait on
	// flow sendMu or network I/O while holding these publication locks.
	vipMu    sync.Mutex
	vip      net.IP
	applyVIP func(net.IP) error

	dataChan chan *buffer.View
	workers  sync.WaitGroup
}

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
	conn        *l3TunnelConn // active, not merely the currently preferred node
	manager     *conntrackMgr
	connecting  chan struct{}
	waitUntil   time.Time
	unavailable bool
}

const (
	foregroundConnectWait    = 250 * time.Millisecond
	defaultReconnectInterval = 5 * time.Second
)

func NewDataPlane(parent context.Context, setup *TransportSetup) *DataPlane {
	ctx, cancel := context.WithCancelCause(parent)
	t := &DataPlane{
		ctx: ctx, setup: *setup, cancel: cancel, vip: slices.Clone(setup.vip.To4()),
		dataChan: make(chan *buffer.View, 4096), groups: make(map[string]*l3Group),
	}
	t.connect = func(ctx context.Context, addr string, manager *conntrackMgr) (*l3TunnelConn, error) {
		info := clientInfo{
			sidProvider:  func() (sessionTicket, error) { return t.snapshot().sessionSID() },
			deviceID:     t.setup.identity.deviceID,
			connectionID: t.setup.identity.connectionID,
		}
		return newL3TunnelConn(ctx, t.setup.dialer, t.setup.tunnelTLS, addr, info, t.setup.identity.signKey[:], manager)
	}
	t.workers.Go(t.watchNodes)
	return t
}

// Only the data plane owns this copy. Dials also consume pending updates
// so they need not wait for the node watcher to run.
func (t *DataPlane) snapshot() gatewaySnapshot {
	t.gatewayMu.Lock()
	defer t.gatewayMu.Unlock()
	select {
	case t.setup.gateway = <-t.setup.updates:
	default:
	}
	return t.setup.gateway
}

// A stale handshake cannot end a newer session or replace a healthy node.
// Terminal failures reach Connection through the packet reader.
func (t *DataPlane) rejectHandshake(generation uint64, group, addr string, err error) {
	current := t.snapshot()
	if current.ticket.generation == generation && current.nodes.nodeForGroup(group) == addr {
		t.cancel(err)
	}
}

func (t *DataPlane) updateVIPLocked(ip net.IP) error {
	ipv4 := ip.To4()
	if ipv4 == nil {
		// A nil or IPv6-only update leaves the running IPv4 address unchanged.
		return nil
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

func (t *DataPlane) watchNodes() {
	for {
		select {
		case <-t.ctx.Done():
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
	t.cancel(nil)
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
	t.publishActiveLocked()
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

// Only the group worker releases connecting. Failure and preference changes
// join that worker, even if the incumbent retires during a candidate dial.
func (t *DataPlane) ensureLocked(id string, g *l3Group, immediate bool) {
	if g.connecting != nil || t.ctx.Err() != nil {
		return
	}
	if g.manager == nil {
		g.manager = newConntrackMgr()
		g.manager.pendingBytes = &t.pendingBytes
		g.manager.drops = &t.packetDrops
	}
	g.connecting = make(chan struct{})
	g.waitUntil = time.Now().Add(foregroundConnectWait)
	t.workers.Go(func() { t.connectGroup(id, g, immediate) })
}

func (g *l3Group) finishLocked() {
	close(g.connecting)
	g.connecting = nil
}

func (t *DataPlane) publishActiveLocked() {
	active := make(activeConnMap)
	for id, group := range t.groups {
		if group.conn != nil {
			active[id] = group.conn
		}
	}
	t.activeConnSnapshot.Store(&active)
}

func (t *DataPlane) getConn(id string) (*l3TunnelConn, error) {
	if active := t.activeConnSnapshot.Load(); active != nil {
		if conn := (*active)[id]; conn != nil {
			select {
			case <-t.ctx.Done():
				return nil, net.ErrClosed
			default:
				return conn, nil
			}
		}
	}
	t.connsMu.Lock()
	if t.ctx.Err() != nil {
		t.connsMu.Unlock()
		return nil, net.ErrClosed
	}
	g := t.groups[id]
	if g == nil {
		g = &l3Group{}
		t.groups[id] = g
	}
	if conn := g.conn; conn != nil {
		t.connsMu.Unlock()
		return conn, nil
	}
	t.ensureLocked(id, g, true)
	ready, deadline := g.connecting, g.waitUntil
	t.connsMu.Unlock()
	wait := time.Until(deadline)
	if wait <= 0 {
		return nil, context.DeadlineExceeded
	}
	select {
	case <-t.ctx.Done():
		return nil, net.ErrClosed
	case <-time.After(wait):
		return nil, context.DeadlineExceeded
	case <-ready:
	}
	// A just-published connection may already have retired.
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	if t.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if g.conn == nil {
		return nil, context.DeadlineExceeded
	}
	return g.conn, nil
}

func (t *DataPlane) retireConn(id string, conn *l3TunnelConn) {
	t.connsMu.Lock()
	g := t.groups[id]
	if g == nil || g.conn != conn {
		t.connsMu.Unlock()
		return
	}
	g.conn = nil
	g.unavailable = true
	if g.manager != nil {
		g.manager.advanceEpoch()
	}
	t.publishActiveLocked()
	t.ensureLocked(id, g, false)
	t.connsMu.Unlock()
	_ = conn.Close()
}

func (t *DataPlane) prepareNodeChanges() {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	nodes := t.snapshot().nodes
	for id, g := range t.groups {
		if addr := nodes.nodeForGroup(id); addr != "" && g.conn != nil && addr != g.conn.addr {
			t.ensureLocked(id, g, true)
		}
	}
}

func isOpenL3Conn(conn *l3TunnelConn) bool {
	select {
	case <-conn.closeCh:
		return false
	default:
		return true
	}
}

func (t *DataPlane) connectGroup(id string, g *l3Group, immediate bool) {
	interval := t.reconnectInterval
	if interval <= 0 {
		interval = defaultReconnectInterval
	}
	for retry := !immediate; t.ctx.Err() == nil; retry = true {
		if retry {
			t.connsMu.Lock()
			if g.conn == nil {
				g.unavailable = true
			}
			t.connsMu.Unlock()
			select {
			case <-t.ctx.Done():
				return
			case <-time.After(interval):
			}
			g.manager.removeExpired(nil)
		}
		// Serialize the final preference check with node notifications.
		t.connsMu.Lock()
		addr := t.snapshot().nodes.nodeForGroup(id)
		if g.conn != nil && g.conn.addr == addr && isOpenL3Conn(g.conn) {
			g.finishLocked()
			t.connsMu.Unlock()
			return
		}
		t.connsMu.Unlock()
		if addr == "" || t.ctx.Err() != nil {
			continue
		}
		if retry {
			t.reconnectAttempts.Add(1)
		}
		ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		conn, err := t.connect(ctx, addr, g.manager)
		cancel()
		if err != nil {
			var rejected *l3HandshakeRejection
			if errors.As(err, &rejected) {
				t.connsMu.Lock()
				if g.conn == nil || !isOpenL3Conn(g.conn) || g.conn.addr == addr {
					t.rejectHandshake(rejected.generation, id, addr, err)
				}
				t.connsMu.Unlock()
			}
			continue
		}
		conn.addr = addr
		if t.publishConn(id, g, conn) {
			t.runConn(id, conn)
			return
		}
		_ = conn.Close()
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
	t.retireConn(nodeGroupID, conn)
	loops.Wait()
}

func (t *DataPlane) publishConn(nodeGroupID string, group *l3Group, conn *l3TunnelConn) bool {
	t.vipMu.Lock()
	var previous *l3TunnelConn
	defer func() {
		t.vipMu.Unlock()
		if previous != nil && previous != conn {
			_ = previous.Close()
		}
	}()
	snapshot := t.snapshot()
	if t.ctx.Err() != nil || snapshot.nodes.nodeForGroup(nodeGroupID) != conn.addr ||
		(conn.sessionGeneration != 0 && snapshot.ticket.generation != conn.sessionGeneration) {
		return false
	}
	// Only this group's worker publishes. Shutdown cannot detach the
	// group while vipMu is held.
	// A connection remains unpublished until the stack accepted its
	// handshake VIP. The callback must not run under connsMu.
	if err := t.updateVIPLocked(conn.initialVIP); err != nil {
		log.Warnf("tunnel", "L3 tunnel not activated: %v", err)
		return false
	}
	if t.ctx.Err() != nil {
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
	group.conn = conn
	group.unavailable = false
	conn.onVIP = func(ip net.IP) { t.updateConnVIP(nodeGroupID, conn, ip) }
	conn.info.onSessionInvalid = func(generation uint64, err error) {
		t.vipMu.Lock()
		defer t.vipMu.Unlock()
		if t.activeConn(nodeGroupID, conn) && t.snapshot().ticket.generation == generation {
			t.cancel(err)
		}
	}
	group.finishLocked()
	t.publishActiveLocked()
	return true
}

func (t *DataPlane) updateConnVIP(nodeGroupID string, conn *l3TunnelConn, ip net.IP) {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	if t.activeConn(nodeGroupID, conn) {
		if err := t.updateVIPLocked(ip); err != nil {
			log.Warnf("tunnel", "L3 tunnel virtual IP update rejected: %v", err)
		}
	}
}

func (t *DataPlane) activeConn(nodeGroupID string, conn *l3TunnelConn) bool {
	if t.ctx.Err() != nil || !isOpenL3Conn(conn) {
		return false
	}
	t.connsMu.Lock()
	group := t.groups[nodeGroupID]
	active := group != nil && group.conn == conn
	t.connsMu.Unlock()
	return active
}
