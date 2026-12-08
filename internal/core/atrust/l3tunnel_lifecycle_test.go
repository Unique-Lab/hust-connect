// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func testSID() (sessionTicket, error) { return sessionTicket{sid: "sid"}, nil }

func newSessionTestClient() *Control {
	client := NewControl(ControlOptions{})
	client.setSessionSID("sid", nil)
	return client
}

func TestDefaultHeartbeatIntervalMatchesOfficialClient(t *testing.T) {
	if defaultHeartbeatInterval != 5*time.Second {
		t.Fatalf("default heartbeat interval = %v, want 5s", defaultHeartbeatInterval)
	}
}

func TestDefaultAuthTimingMatchesOfficialClient(t *testing.T) {
	if defaultAuthTimeout != 5*time.Second {
		t.Fatalf("default auth timeout = %v, want 5s", defaultAuthTimeout)
	}
	if defaultAuthRetryWait != 10*time.Second {
		t.Fatalf("default auth retry wait = %v, want 10s", defaultAuthRetryWait)
	}
	if defaultAuthMaxAttempts != 3 {
		t.Fatalf("default auth attempts = %d, want 3", defaultAuthMaxAttempts)
	}
}

func TestForwardFromConnPreservesPacket(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	conn := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		incoming:     make(chan []byte, 1),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	tunnel := &DataPlane{
		groups:   map[string]*l3Group{"group": {conn: conn}},
		dataChan: make(chan []byte, 1),
		closeCh:  make(chan struct{}),
	}
	want := makeUDPPacket(12345, 53)
	done := make(chan struct{})
	go func() {
		tunnel.forwardFromConn("group", conn)
		close(done)
	}()
	conn.incoming <- want

	select {
	case got := <-tunnel.dataChan:
		if !bytes.Equal(got, want) {
			t.Fatalf("forwarded packet = % X, want % X", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("packet was not forwarded")
	}
	_ = conn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("forwarder did not stop after connection close")
	}
}

func TestGetConnCoalescesConcurrentConnects(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	tunnel := &DataPlane{
		setup:    TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
		dataChan: make(chan []byte, 1),
		closeCh:  make(chan struct{}),
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	transport := &trackingNetConn{closed: make(chan struct{})}
	want := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		incoming:     make(chan []byte),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return want, nil
	}

	const callers = 16
	results := make(chan *l3TunnelConn, callers)
	errs := make(chan error, callers)
	for range callers {
		go func() {
			conn, err := tunnel.getConn("group")
			results <- conn
			errs <- err
		}()
	}
	<-started
	time.Sleep(20 * time.Millisecond)
	close(release)

	for range callers {
		if err := <-errs; err != nil {
			t.Fatalf("getConn() error = %v", err)
		}
		if got := <-results; got != want {
			t.Fatalf("getConn() = %p, want %p", got, want)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("connect calls = %d, want 1", got)
	}
	tunnel.Close()
}

func TestTunnelAuthUsesContextDeadline(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	conn := &l3TunnelConn{
		tlsConn: tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
	}
	wantDeadline := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), wantDeadline)
	defer cancel()

	if err := withHandshakeDeadline(ctx, conn.tlsConn, func() error {
		deadlines := transport.recordedDeadlines()
		if len(deadlines) != 1 || !deadlines[0].Equal(wantDeadline) {
			t.Fatalf("active deadlines = %v, want [%v]", deadlines, wantDeadline)
		}
		return nil
	}); err != nil {
		t.Fatalf("withHandshakeDeadline() error = %v", err)
	}
	deadlines := transport.recordedDeadlines()
	if len(deadlines) != 2 || !deadlines[1].IsZero() {
		t.Fatalf("recorded deadlines = %v, want active deadline followed by zero", deadlines)
	}
}

type writeDeadlinePipe struct {
	net.Conn
	deadline time.Time
}

func (p *writeDeadlinePipe) SetWriteDeadline(deadline time.Time) error {
	p.deadline = deadline
	// Exercise the real timeout path without waiting for the production budget.
	return p.Conn.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
}

func TestL3FrameWriteTimeoutTriggersReconnectPath(t *testing.T) {
	transport, peer := net.Pipe()
	defer transport.Close()
	defer peer.Close()
	pipe := &writeDeadlinePipe{Conn: transport}
	conn := &l3TunnelConn{tlsConn: tls.Client(pipe, &tls.Config{ServerName: "node.test"})}
	start := time.Now()
	err := conn.writeFrame([]byte{l3Version, cmdHeartbeatReq, 0, 0})
	var timeout net.Error
	if !isClosedConnErr(err) || !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("frame write = %v, want a timeout eligible for reconnect", err)
	}
	if pipe.deadline.Before(start.Add(l3FrameWriteTimeout)) || pipe.deadline.After(time.Now().Add(l3FrameWriteTimeout)) {
		t.Fatalf("frame deadline = %v, want write budget %v", pipe.deadline, l3FrameWriteTimeout)
	}
}

func TestL3ForwarderEvictsClosedConnectionWhileBlocked(t *testing.T) {
	conn := &l3TunnelConn{
		tlsConn:  tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
		closeCh:  make(chan struct{}),
		incoming: make(chan []byte),
	}
	tunnel := &DataPlane{
		closeCh:  make(chan struct{}),
		dataChan: make(chan []byte),
		groups:   map[string]*l3Group{"group": {conn: conn}},
	}
	defer tunnel.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		tunnel.forwardFromConn("group", conn)
	}()
	select {
	case conn.incoming <- make([]byte, 20):
	case <-time.After(time.Second):
		t.Fatal("forwarder did not read the packet")
	}
	_ = conn.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("forwarder did not exit after close")
	}
	if tunnel.groups["group"].conn != nil {
		t.Fatal("forwarder left a closed connection in the node cache")
	}
}

func TestTunnelReconnectUsesFixedIntervalUntilSuccessAndSharesResult(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	tunnel := &DataPlane{
		setup:             TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
		dataChan:          make(chan []byte, 1),
		closeCh:           make(chan struct{}),
		reconnectInterval: 10 * time.Millisecond,
	}
	transport := &trackingNetConn{closed: make(chan struct{})}
	want := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		incoming:     make(chan []byte),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	var calls atomic.Int32
	var attemptTimes []time.Time
	var attemptTimesMu sync.Mutex
	tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		call := calls.Add(1)
		attemptTimesMu.Lock()
		attemptTimes = append(attemptTimes, time.Now())
		attemptTimesMu.Unlock()
		if call <= 6 {
			return nil, fmt.Errorf("dial failed: %w", net.ErrClosed)
		}
		return want, nil
	}

	tunnel.startReconnect("group")
	got, err := tunnel.getConn("group")
	if err != nil {
		t.Fatalf("getConn() error = %v", err)
	}
	if got != want {
		t.Fatalf("getConn() = %p, want %p", got, want)
	}
	if calls.Load() != 7 {
		t.Fatalf("connect calls = %d, want 7", calls.Load())
	}
	attemptTimesMu.Lock()
	defer attemptTimesMu.Unlock()
	for i := 1; i < len(attemptTimes); i++ {
		elapsed := attemptTimes[i].Sub(attemptTimes[i-1])
		if elapsed < 8*time.Millisecond || elapsed > 100*time.Millisecond {
			t.Fatalf("retry delay %d = %s, want fixed 10ms interval", i, elapsed)
		}
	}
	tunnel.Close()
}

func TestReconnectDoesNotRaceForegroundConnect(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	tunnel := &DataPlane{
		setup:             TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
		dataChan:          make(chan []byte, 1),
		closeCh:           make(chan struct{}),
		reconnectInterval: time.Millisecond,
	}
	started := make(chan struct{})
	release := make(chan struct{})
	transport := &trackingNetConn{closed: make(chan struct{})}
	want := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		incoming:     make(chan []byte),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	var calls atomic.Int32
	tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		calls.Add(1)
		close(started)
		<-release
		return want, nil
	}

	result := make(chan *l3TunnelConn, 1)
	go func() {
		conn, _ := tunnel.getConn("group")
		result <- conn
	}()
	<-started
	tunnel.startReconnect("group")
	close(release)
	if got := <-result; got != want {
		t.Fatalf("getConn() = %p, want %p", got, want)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("connect calls = %d, want 1", got)
	}
	tunnel.Close()
}

func TestTunnelReconnectStopsWhenTunnelCloses(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	tunnel := &DataPlane{
		setup:             TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
		dataChan:          make(chan []byte, 1),
		closeCh:           make(chan struct{}),
		reconnectInterval: time.Hour,
	}
	attempted := make(chan struct{})
	tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		close(attempted)
		return nil, fmt.Errorf("dial failed: %w", net.ErrClosed)
	}

	result := make(chan error, 1)
	go func() {
		_, err := tunnel.getConn("group")
		result <- err
	}()
	<-attempted
	tunnel.Close()
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("getConn() error = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("getConn() did not stop after tunnel close")
	}
}

func TestTunnelReconnectPreservesConntrackAndToken(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	tunnel := &DataPlane{
		setup:             TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
		dataChan:          make(chan []byte, 1),
		closeCh:           make(chan struct{}),
		reconnectInterval: time.Millisecond,
	}
	var calls atomic.Int32
	var first, second *l3TunnelConn
	tunnel.connect = func(_ context.Context, _ string, manager *conntrackMgr) (*l3TunnelConn, error) {
		conn := &l3TunnelConn{
			tlsConn:      tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{InsecureSkipVerify: true}),
			incoming:     make(chan []byte),
			closeCh:      make(chan struct{}),
			conntrackMgr: manager,
		}
		if calls.Add(1) == 1 {
			first = conn
		} else {
			second = conn
		}
		return conn, nil
	}

	conn, err := tunnel.getConn("group")
	if err != nil {
		t.Fatal(err)
	}
	manager := conn.conntrackMgr
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	manager.completeAuth(ct.authID, "connect-token", nil)

	tunnel.evictConn("group", conn)
	tunnel.startReconnect("group")
	reconnected, err := tunnel.getConn("group")
	if err != nil {
		t.Fatal(err)
	}
	if first != conn || second != reconnected || calls.Load() != 2 {
		t.Fatalf("connections = first %p second %p calls %d", first, second, calls.Load())
	}
	if reconnected.conntrackMgr != manager {
		t.Fatal("reconnect replaced the node group's conntrack manager")
	}
	if manager.getByKey(ct.key) != ct {
		t.Fatal("reconnect replaced the authenticated conntrack")
	}
	if token, authErr, authenticated := manager.authResult(ct); !authenticated || authErr != nil || token != "connect-token" {
		t.Fatalf("auth result after reconnect = token %q, err %v, authenticated %t", token, authErr, authenticated)
	}
	manager.mu.Lock()
	closedBeforeTunnelClose := manager.closed
	manager.mu.Unlock()
	if closedBeforeTunnelClose {
		t.Fatal("transport close also closed the shared conntrack manager")
	}

	tunnel.Close()
	manager.mu.Lock()
	closedAfterTunnelClose := manager.closed
	manager.mu.Unlock()
	if !closedAfterTunnelClose {
		t.Fatal("tunnel close did not close the shared conntrack manager")
	}
}

func TestTunnelRecoversFromReadAndHeartbeatFailures(t *testing.T) {
	tests := []struct {
		name  string
		start func(*l3TunnelConn)
	}{
		{
			name: "TLS EOF",
			start: func(conn *l3TunnelConn) {
				conn.reader = bufio.NewReader(bytes.NewReader(nil))
				go conn.readLoop()
			},
		},
		{
			name: "unknown version",
			start: func(conn *l3TunnelConn) {
				conn.reader = bufio.NewReader(bytes.NewReader([]byte{0xff, cmdDataResp}))
				go conn.readLoop()
			},
		},
		{
			name: "unknown command",
			start: func(conn *l3TunnelConn) {
				conn.reader = bufio.NewReader(bytes.NewReader([]byte{l3Version, 0x92}))
				go conn.readLoop()
			},
		},
		{
			name: "late tunnel auth",
			start: func(conn *l3TunnelConn) {
				conn.reader = bufio.NewReader(bytes.NewReader([]byte{0x53, 0x00, 0x00, 0x00}))
				go conn.readLoop()
			},
		},
		{
			name: "truncated frame",
			start: func(conn *l3TunnelConn) {
				conn.reader = bufio.NewReader(bytes.NewReader([]byte{l3Version, cmdDataResp, 0x00, 0x04, 0x45}))
				go conn.readLoop()
			},
		},
		{
			name: "heartbeat lost",
			start: func(conn *l3TunnelConn) {
				conn.heartbeatInterval = time.Millisecond
				conn.heartbeatMissLimit = 1
				atomic.StoreInt32(&conn.heartbeatMisses, 1)
				go conn.heartbeatLoop()
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := newSessionTestClient()
			client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
			manager := newConntrackMgr()
			oldConn := &l3TunnelConn{
				tlsConn:      tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{InsecureSkipVerify: true}),
				incoming:     make(chan []byte),
				closeCh:      make(chan struct{}),
				conntrackMgr: manager,
			}
			reconnected := make(chan *l3TunnelConn, 1)
			tunnel := &DataPlane{
				setup:             TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
				groups:            map[string]*l3Group{"group": {conn: oldConn, manager: manager}},
				dataChan:          make(chan []byte, 1),
				closeCh:           make(chan struct{}),
				reconnectInterval: time.Millisecond,
			}
			tunnel.connect = func(_ context.Context, _ string, gotManager *conntrackMgr) (*l3TunnelConn, error) {
				conn := &l3TunnelConn{
					tlsConn:      tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{InsecureSkipVerify: true}),
					incoming:     make(chan []byte),
					closeCh:      make(chan struct{}),
					conntrackMgr: gotManager,
				}
				reconnected <- conn
				return conn, nil
			}

			go tunnel.forwardFromConn("group", oldConn)
			test.start(oldConn)
			select {
			case newConn := <-reconnected:
				if newConn.conntrackMgr != manager {
					t.Fatal("recovery replaced conntrack manager")
				}
			case <-time.After(time.Second):
				t.Fatal("failure did not establish a replacement tunnel")
			}
			tunnel.Close()
		})
	}
}

func TestTunnelRecoversFromDataWriteFailure(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	manager := newConntrackMgr()
	packet := header.IPv4(makeUDPPacket(12345, 53))
	meta, err := buildPacketMeta(packet)
	if err != nil {
		t.Fatal(err)
	}
	ct := manager.getOrCreate(meta, "app")
	manager.completeAuth(ct.authID, "connect-token", nil)
	oldConn := &l3TunnelConn{
		tlsConn:        tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{InsecureSkipVerify: true}),
		incoming:       make(chan []byte),
		closeCh:        make(chan struct{}),
		conntrackMgr:   manager,
		info:           clientInfo{sidProvider: testSID},
		writeFrameHook: func([]byte) error { return net.ErrClosed },
	}
	tunnel := &DataPlane{
		setup:             TransportSetup{ctx: client.Context(), snapshot: client.snapshot},
		groups:            map[string]*l3Group{"group": {conn: oldConn, manager: manager}},
		dataChan:          make(chan []byte, 1),
		closeCh:           make(chan struct{}),
		reconnectInterval: time.Millisecond,
	}
	written := make(chan []byte, 1)
	tunnel.connect = func(_ context.Context, _ string, gotManager *conntrackMgr) (*l3TunnelConn, error) {
		return &l3TunnelConn{
			tlsConn:      tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{InsecureSkipVerify: true}),
			incoming:     make(chan []byte),
			closeCh:      make(chan struct{}),
			conntrackMgr: gotManager,
			info:         clientInfo{sidProvider: testSID},
			writeFrameHook: func(frame []byte) error {
				written <- append([]byte(nil), frame...)
				return nil
			},
		}, nil
	}

	if err := tunnel.writePacket(packet, meta, "app", "group"); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-written:
		if !bytes.Contains(frame, []byte("connect-token")) {
			t.Fatalf("replacement tunnel did not reuse connect token: % X", frame)
		}
	case <-time.After(time.Second):
		t.Fatal("packet was not retried on a replacement tunnel")
	}
	if dropped := tunnel.packetDrops.totals[l3DropClosed].Load(); dropped != 0 {
		t.Fatalf("successfully retried packet was counted as dropped: %d", dropped)
	}
	tunnel.Close()
}

func TestForwardFromConnStopsWhenTunnelClosesWithFullQueue(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	conn := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		incoming:     make(chan []byte),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	tunnel := &DataPlane{
		groups:   map[string]*l3Group{"group": {conn: conn}},
		dataChan: make(chan []byte, 1),
		closeCh:  make(chan struct{}),
	}
	tunnel.dataChan <- []byte("queue full")
	done := make(chan struct{})
	go func() {
		tunnel.forwardFromConn("group", conn)
		close(done)
	}()
	sent := make(chan struct{})
	go func() {
		conn.incoming <- makeUDPPacket(12345, 53)
		close(sent)
	}()
	select {
	case <-sent:
	case <-time.After(time.Second):
		t.Fatal("forwarder did not receive packet")
	}

	tunnel.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("forwarder remained blocked after tunnel close")
	}
}

func TestReadLoopProcessesControlFramesWhenIncomingQueueIsFull(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	packet := makeUDPPacket(12345, 53)
	frameData := append([]byte{l3Version, cmdDataResp, byte(len(packet) >> 8), byte(len(packet))}, packet...)
	frameData = append(frameData, l3Version, cmdHeartbeatResp, 0x00, 0x00)
	conn := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		reader:       bufio.NewReader(bytes.NewReader(frameData)),
		incoming:     make(chan []byte, 1),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	atomic.StoreInt32(&conn.heartbeatMisses, 2)
	conn.incoming <- []byte("already queued")
	done := make(chan struct{})
	go func() {
		conn.readLoop()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("read loop remained blocked by full incoming queue")
	}
	if misses := atomic.LoadInt32(&conn.heartbeatMisses); misses != 0 {
		t.Fatalf("heartbeat misses = %d, want control response processed", misses)
	}
	if got := <-conn.incoming; !bytes.Equal(got, []byte("already queued")) {
		t.Fatalf("full queue content changed to % X", got)
	}
}

func TestIncomingFullQueueDropsPacket(t *testing.T) {
	conn := &l3TunnelConn{
		incoming: make(chan []byte, 1),
		closeCh:  make(chan struct{}),
	}
	conn.incoming <- []byte("full")
	if !conn.deliverIncoming([]byte("dropped")) {
		t.Fatal("full queue was treated as a closed connection")
	}
	if got := <-conn.incoming; !bytes.Equal(got, []byte("full")) {
		t.Fatalf("queued packet = %q, want original packet", got)
	}
	close(conn.closeCh)
	if conn.deliverIncoming([]byte("closed")) {
		t.Fatal("packet was accepted after close")
	}
}

func TestHeartbeatTimeoutClosesTunnelConnection(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	var probes atomic.Int32
	conn := &l3TunnelConn{
		tlsConn:            tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		closeCh:            make(chan struct{}),
		conntrackMgr:       newConntrackMgr(),
		heartbeatInterval:  5 * time.Millisecond,
		heartbeatMissLimit: 2,
		info:               clientInfo{sidProvider: testSID},
		writeFrameHook:     func([]byte) error { probes.Add(1); return nil },
	}

	go conn.heartbeatLoop()
	select {
	case <-conn.closeCh:
	case <-time.After(time.Second):
		t.Fatal("heartbeat timeout did not close the tunnel connection")
	}
	select {
	case <-transport.closed:
		if probes.Load() != conn.heartbeatMissLimit {
			t.Fatalf("sent %d probes, want %d", probes.Load(), conn.heartbeatMissLimit)
		}
	case <-time.After(time.Second):
		t.Fatal("heartbeat timeout did not close the transport")
	}
}

func TestHeartbeatWaitsForFirstInterval(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	written := make(chan struct{}, 1)
	conn := &l3TunnelConn{
		tlsConn:            tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		closeCh:            make(chan struct{}),
		conntrackMgr:       newConntrackMgr(),
		heartbeatInterval:  50 * time.Millisecond,
		heartbeatMissLimit: 2,
		info:               clientInfo{sidProvider: testSID},
		writeFrameHook: func([]byte) error {
			written <- struct{}{}
			return nil
		},
	}
	go conn.heartbeatLoop()
	select {
	case <-written:
		t.Fatal("heartbeat was sent before the first interval")
	case <-time.After(15 * time.Millisecond):
	}
	select {
	case <-written:
	case <-time.After(time.Second):
		t.Fatal("heartbeat was not sent after the first interval")
	}
	_ = conn.Close()
}

func TestPooledDataPayloadPreservesWireFormat(t *testing.T) {
	got := getDataPayload("x", []byte{1, 2, 3})
	want := []byte{l3Version, cmdDataReq, 0x01, 'x', 0x00, 0x00, 0x01, 0x00, 0x03, 0x01, 0x02, 0x03}
	if !bytes.Equal(got.payload, want) {
		t.Fatalf("pooled payload = % X, want % X", got.payload, want)
	}
	putDataPayload(got)

	next := getDataPayload("yz", []byte{4, 5})
	wantNext := []byte{l3Version, cmdDataReq, 0x02, 'y', 'z', 0x00, 0x00, 0x01, 0x00, 0x02, 0x04, 0x05}
	if !bytes.Equal(next.payload, wantNext) {
		t.Fatalf("reused payload = % X, want % X", next.payload, wantNext)
	}
	putDataPayload(next)
}

func TestReadDataResponseUsesLengthPrefix(t *testing.T) {
	payload := makeUDPPacket(12345, 53)
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)

	got, err := readSizedPayload(bufio.NewReader(bytes.NewReader(frame)))
	if err != nil {
		t.Fatalf("readSizedPayload() error = %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload=% X, want % X", got, payload)
	}
}

type limitedReader struct {
	reader io.Reader
	limit  int
}

func (r limitedReader) Read(p []byte) (int, error) {
	if len(p) > r.limit {
		p = p[:r.limit]
	}
	return r.reader.Read(p)
}

func TestReadFrameHandlesSplitAndCoalescedFrames(t *testing.T) {
	data := []byte{
		l3Version, cmdAuthResp, 0x84, 0x00, 0x02, 'o', 'k',
		l3Version, cmdHeartbeatResp, 0x00, 0x00,
	}
	conn := &l3TunnelConn{reader: bufio.NewReaderSize(limitedReader{reader: bytes.NewReader(data), limit: 1}, 2)}

	authFrame, err := conn.readFrame()
	if err != nil {
		t.Fatalf("readFrame(auth) error = %v", err)
	}
	if authFrame.cmd != cmdAuthResp || authFrame.status != 0x84 || !bytes.Equal(authFrame.payload, []byte("ok")) {
		t.Fatalf("auth frame = %#v", authFrame)
	}
	heartbeatFrame, err := conn.readFrame()
	if err != nil {
		t.Fatalf("readFrame(heartbeat) error = %v", err)
	}
	if heartbeatFrame.cmd != cmdHeartbeatResp || heartbeatFrame.status != 0 || len(heartbeatFrame.payload) != 0 {
		t.Fatalf("heartbeat frame = %#v", heartbeatFrame)
	}
}

func TestReadFrameRejectsUnknownProtocolHeaders(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{name: "version", data: []byte{0x04, cmdDataResp}, want: "version 0x04"},
		{name: "command", data: []byte{l3Version, 0x92, 0x00, 0x00}, want: "command 0x92"},
		{name: "late tunnel auth", data: []byte{0x53, 0x00, 0x00, 0x00}, want: "version 0x53"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn := &l3TunnelConn{reader: bufio.NewReader(bytes.NewReader(test.data))}
			_, err := conn.readFrame()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("readFrame() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestReceiveDataHandlesMultipleAndPartialPackets(t *testing.T) {
	first := makeUDPPacket(12345, 53)
	second := makeUDPPacket(23456, 443)
	stream := append(append([]byte{}, first...), second[:10]...)
	conn := &l3TunnelConn{incoming: make(chan []byte, 2), conntrackMgr: newConntrackMgr()}
	if !conn.receiveData(stream) || len(conn.incoming) != 1 || !bytes.Equal(<-conn.incoming, first) {
		t.Fatal("first packet missing from coalesced and partial frame")
	}
	if !conn.receiveData(second[10:]) || len(conn.incoming) != 1 ||
		!bytes.Equal(<-conn.incoming, second) || len(conn.dataStream) != 0 {
		t.Fatal("second packet was not reassembled")
	}
}

func TestReceiveDataAcceptsLargePacketAcrossFrames(t *testing.T) {
	packet := make([]byte, 2000)
	packet[0] = header.IPv4Version<<4 | 5
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))

	conn := &l3TunnelConn{incoming: make(chan []byte, 1), conntrackMgr: newConntrackMgr()}
	if !conn.receiveData(packet[:1000]) || len(conn.incoming) != 0 || len(conn.dataStream) != 1000 {
		t.Fatal("large partial packet was not retained")
	}
	if !conn.receiveData(packet[1000:]) || len(conn.incoming) != 1 ||
		!bytes.Equal(<-conn.incoming, packet) || len(conn.dataStream) != 0 {
		t.Fatal("large packet was not reassembled")
	}
}

func TestReceiveDataTransfersOwnedPacketAndDropsMalformedSuffix(t *testing.T) {
	conn := &l3TunnelConn{incoming: make(chan []byte, 2), conntrackMgr: newConntrackMgr()}
	packet := makeUDPPacket(12345, 53)
	if !conn.receiveData(packet) || len(conn.incoming) != 1 || &(<-conn.incoming)[0] != &packet[0] {
		t.Fatal("complete frame did not transfer its packet")
	}
	malformed := append(append([]byte{}, packet...), 0x45, 0, 0, 1)
	if !conn.receiveData(malformed) || len(conn.dataStream) != 0 ||
		len(conn.incoming) != 1 || !bytes.Equal(<-conn.incoming, packet) {
		t.Fatal("malformed suffix prevented delivery or carried over into the next frame")
	}
}

func BenchmarkGetDataPayload(b *testing.B) {
	packet := make([]byte, 1400)
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	for i := 0; i < b.N; i++ {
		payload := getDataPayload("connect-token", packet)
		putDataPayload(payload)
	}
}

func TestL3ConnWritePreservesLengthAndResourceError(t *testing.T) {
	tunnel := &DataPlane{closeCh: make(chan struct{})}
	conn := &L3Conn{l3Tunnel: tunnel, closeCh: make(chan struct{})}
	packet := makeUDPPacket(12345, 53)

	n, err := conn.Write(packet)
	if n != len(packet) {
		t.Fatalf("Write() length = %d, want %d", n, len(packet))
	}
	if !errors.Is(err, ErrResourceNotFound) {
		t.Fatalf("Write() error = %v, want resource-not-found", err)
	}
}

func TestL3ConnReadPacketTransfersOwnership(t *testing.T) {
	packet := make([]byte, 1500)
	tunnel := &DataPlane{
		dataChan: make(chan []byte, 1),
		closeCh:  make(chan struct{}),
	}
	tunnel.dataChan <- packet
	conn := &L3Conn{l3Tunnel: tunnel, closeCh: make(chan struct{})}

	got, err := conn.ReadPacket()
	if err != nil || len(got) != len(packet) || &got[0] != &packet[0] {
		t.Fatalf("ReadPacket copied or changed the packet: length=%d, error=%v", len(got), err)
	}
}

func TestClosedTunnelErrorsIncludeEOF(t *testing.T) {
	for _, err := range []error{
		io.EOF,
		io.ErrUnexpectedEOF,
		fmt.Errorf("tls write failed: %w", io.EOF),
		net.ErrClosed,
	} {
		if !isClosedConnErr(err) {
			t.Fatalf("isClosedConnErr(%v) = false, want true", err)
		}
	}
	if isClosedConnErr(errors.New("authentication denied")) {
		t.Fatal("authentication error was classified as a closed tunnel")
	}
}

func TestL3ConnWritesDoNotBlockUnrelatedFlows(t *testing.T) {
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	conn := &L3Conn{l3Tunnel: &DataPlane{closeCh: make(chan struct{})}, closeCh: make(chan struct{}), writePacket: func(packet []byte) error {
		if packet[0] == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return nil
	}}

	firstDone := make(chan struct{})
	go func() {
		_, _ = conn.Write([]byte{1})
		close(firstDone)
	}()
	select {
	case <-firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first write did not start")
	}

	secondDone := make(chan struct{})
	go func() {
		_, _ = conn.Write([]byte{2})
		close(secondDone)
	}()
	select {
	case <-secondDone:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("unrelated write was blocked by the first flow")
	}

	close(releaseFirst)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first write did not finish")
	}
}

func TestL3ConnCloseUnblocksRead(t *testing.T) {
	tunnel := &DataPlane{dataChan: make(chan []byte), closeCh: make(chan struct{})}
	conn := &L3Conn{l3Tunnel: tunnel, closeCh: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := conn.ReadPacket()
		done <- err
	}()

	if err := conn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read() error = %v, want net.ErrClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock Read")
	}
}

func TestL3TunnelCloseUnblocksL3ConnRead(t *testing.T) {
	tunnel := &DataPlane{
		dataChan: make(chan []byte),
		closeCh:  make(chan struct{}),
	}
	conn := &L3Conn{l3Tunnel: tunnel, closeCh: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := conn.ReadPacket()
		done <- err
	}()

	tunnel.Close()
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Read() error = %v, want EOF", err)
		}
	case <-time.After(time.Second):
		t.Fatal("tunnel close did not unblock Read")
	}
}

func TestEvictConnClosesRemovedTunnel(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	conn := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	tunnel := &DataPlane{groups: map[string]*l3Group{"group": {conn: conn}}}

	tunnel.evictConn("group", conn)

	select {
	case <-conn.closeCh:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("evicted tunnel connection was not closed")
	}
	select {
	case <-transport.closed:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("evicted tunnel transport was not closed")
	}
}

func TestNodeReplacementRequiresVIPBeforePublishing(t *testing.T) {
	for _, failVIP := range []bool{true, false} {
		t.Run(fmt.Sprintf("reject_VIP=%t", failVIP), func(t *testing.T) {
			control := newSessionTestClient()
			defer control.Close()
			oldVIP, newVIP := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
			control.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "new.example:443"}})
			makeConn := func(addr string) *l3TunnelConn {
				return &l3TunnelConn{
					addr: addr, closeCh: make(chan struct{}), ready: make(chan struct{}),
					tlsConn:           tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
					sessionGeneration: control.snapshot().ticket.generation,
				}
			}
			old, candidate := makeConn("old.example:443"), makeConn("new.example:443")
			defer candidate.Close()
			call := &l3TunnelConnectCall{done: make(chan struct{})}
			tunnel := &DataPlane{
				setup:   TransportSetup{ctx: control.Context(), snapshot: control.snapshot, withSnapshot: control.withSnapshot},
				groups:  map[string]*l3Group{"group": {conn: old, connecting: call}},
				closeCh: make(chan struct{}), vip: oldVIP,
			}
			defer tunnel.Close()
			candidate.initialVIP = []net.IP{newVIP}
			applied := false
			tunnel.applyVIP = func(ip net.IP) error {
				if !ip.Equal(newVIP) || tunnel.groups["group"].conn != old {
					t.Fatalf("VIP applied out of order: got %v", ip)
				}
				if failVIP {
					return errors.New("fixture VIP failure")
				}
				applied = true
				return nil
			}
			if published := tunnel.publishConn("group", call, candidate); published == failVIP {
				t.Fatalf("publication = %v with VIP failure = %v", published, failVIP)
			}
			if !failVIP {
				if !applied || !tunnel.vip.Equal(newVIP) || call.conn != candidate || isOpenL3Conn(old) {
					t.Fatal("replacement did not apply VIP, publish candidate, and close incumbent")
				}
				select {
				case <-candidate.ready:
				default:
					t.Fatal("candidate not ready after successful publication")
				}
				return
			}
			if !tunnel.vip.Equal(oldVIP) || tunnel.groups["group"].conn != old || !isOpenL3Conn(old) {
				t.Fatal("failed candidate displaced the incumbent or its VIP")
			}
			select {
			case <-candidate.ready:
				t.Fatal("candidate became ready despite failed VIP application")
			default:
			}
			select {
			case <-call.done:
				t.Fatal("waiters observed a failed candidate")
			default:
			}
		})
	}
}

func TestNodeReplacementRejectsOldTicket(t *testing.T) {
	control := newSessionTestClient()
	defer control.Close()
	control.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "candidate.example:443"}})
	call := &l3TunnelConnectCall{done: make(chan struct{})}
	tunnel := &DataPlane{
		setup:  TransportSetup{ctx: control.Context(), snapshot: control.snapshot, withSnapshot: control.withSnapshot},
		groups: map[string]*l3Group{"group": {connecting: call}},
	}
	candidate := &l3TunnelConn{addr: "candidate.example:443", sessionGeneration: control.snapshot().ticket.generation}
	control.setSessionSID("updated", nil)
	if tunnel.publishConn("group", call, candidate) {
		t.Fatal("published candidate authenticated with a stale ticket")
	}
}

func TestNodeRefreshDiscardsInFlightOldConnection(t *testing.T) {
	client := newSessionTestClient()
	defer client.Close()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "old.example:443"}})
	initialVIP, oldVIP, newVIP := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2), net.IPv4(192, 0, 2, 3)
	tunnel := &DataPlane{setup: TransportSetup{ctx: client.Context(), snapshot: client.snapshot}, closeCh: make(chan struct{}), vip: initialVIP}
	tunnel.reconnectInterval = time.Millisecond
	defer tunnel.Close()
	var applied []net.IP
	tunnel.applyVIP = func(ip net.IP) error {
		applied = append(applied, ip)
		return nil
	}
	makeConn := func(manager *conntrackMgr) *l3TunnelConn {
		return &l3TunnelConn{
			tlsConn:      tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
			conntrackMgr: manager, closeCh: make(chan struct{}), ready: make(chan struct{}),
		}
	}
	oldConn := makeConn(nil)
	oldConn.initialVIP = []net.IP{oldVIP}
	entered := make(chan struct{})
	release := make(chan struct{})
	tunnel.connect = func(_ context.Context, addr string, manager *conntrackMgr) (*l3TunnelConn, error) {
		if addr == "old.example:443" {
			close(entered)
			<-release
			return oldConn, nil
		}
		conn := makeConn(manager)
		conn.initialVIP = []net.IP{newVIP}
		return conn, nil
	}
	tunnel.connsMu.Lock()
	call := tunnel.startConnectLocked("group", tunnel.groupLocked("group"), true)
	tunnel.connsMu.Unlock()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first connection attempt did not start")
	}
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "new.example:443"}})
	close(release)

	select {
	case <-call.done:
		if call.conn == nil || call.conn == oldConn || call.conn.addr != "new.example:443" {
			t.Fatal("a completed handshake published the previous node")
		}
	case <-time.After(time.Second):
		t.Fatal("new node was not published")
	}
	select {
	case <-oldConn.closeCh:
	default:
		t.Fatal("old transport remained open")
	}
	select {
	case <-oldConn.ready:
		t.Fatal("old transport was activated")
	default:
	}
	if len(applied) != 1 || !applied[0].Equal(newVIP) {
		t.Fatalf("applied VIPs = %v, want only %v", applied, newVIP)
	}
	updatedVIP := net.IPv4(192, 0, 2, 4)
	call.conn.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.4"}`))
	if vip, err := tunnel.IP(); err != nil || !vip.Equal(updatedVIP) {
		t.Fatalf("current node's VIP notification = %v (err %v), want %v", vip, err, updatedVIP)
	}
	tunnel.evictConn("group", call.conn)
	call.conn.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.5"}`))
	if vip, err := tunnel.IP(); err != nil || !vip.Equal(updatedVIP) {
		t.Fatalf("late VIP notification changed the address to %v (err %v)", vip, err)
	}
}

func TestUnchangedBestNodeKeepsTunnelConnection(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	conn := &l3TunnelConn{
		addr:         "best.example:443",
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	tunnel := &DataPlane{groups: map[string]*l3Group{"group": {conn: conn}}}

	tunnel.setup.snapshot = func() gatewaySnapshot {
		return gatewaySnapshot{nodes: nodeSnapshot{addresses: map[string]string{"group": "best.example:443"}}}
	}
	tunnel.setup.ctx = t.Context()
	tunnel.prepareNodeChanges()

	tunnel.connsMu.Lock()
	got := tunnel.groups["group"].conn
	tunnel.connsMu.Unlock()
	if got != conn {
		t.Fatal("unchanged tunnel connection was evicted")
	}
}

func TestConntrackCapacityIsBounded(t *testing.T) {
	const maxEntries = 16384
	manager := newConntrackMgr()
	for i := 0; i < maxEntries+3616; i++ {
		manager.getOrCreate(packetMeta{srcPort: uint16(i)}, "app")
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if entries := len(manager.byKey); entries > maxEntries {
		t.Fatalf("byKey entries = %d, want at most %d", entries, maxEntries)
	}
	if entries := len(manager.byID); entries > maxEntries {
		t.Fatalf("byID entries = %d, want at most %d", entries, maxEntries)
	}
	if manager.byKey[packetMeta{}] != nil {
		t.Fatal("least recently used conntrack entry was not evicted")
	}
}

func TestConntrackExpiryRemovesBothIndexes(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	first := manager.getOrCreate(testPacketKey("first"), "app")
	now = now.Add(30 * time.Second)
	second := manager.getOrCreate(testPacketKey("second"), "app")
	now = now.Add(31 * time.Second)

	manager.removeExpired()

	if manager.getByKey(first.key) != nil || manager.getByID(first.authID) != nil {
		t.Fatal("expired conntrack remained in an index")
	}
	if manager.getByKey(second.key) != second || manager.getByID(second.authID) != second {
		t.Fatal("active conntrack was removed")
	}
}

func TestPendingPacketsFlushInOrderAfterAuthentication(t *testing.T) {
	manager := newConntrackMgr()
	frames := make([][]byte, 0, 3)
	conn := &l3TunnelConn{
		closeCh:      make(chan struct{}),
		authWake:     make(chan struct{}, 1),
		conntrackMgr: manager,
		info:         clientInfo{sidProvider: testSID},
		writeFrameHook: func(frame []byte) error {
			frames = append(frames, append([]byte(nil), frame...))
			return nil
		},
	}
	meta := packetMeta{
		proto: 17,
		srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 1},
		srcPort: 12345, dstPort: 53,
	}
	first := makeUDPPacket(12345, 53)
	wantFirst := append([]byte(nil), first...)
	second := makeUDPPacket(12345, 54)
	if err := conn.WritePacket(meta, "app", first); err != nil {
		t.Fatalf("first WritePacket() error = %v", err)
	}
	if err := conn.WritePacket(meta, "app", second); err != nil {
		t.Fatalf("second WritePacket() error = %v", err)
	}
	first[0] = 0
	if len(frames) != 0 {
		t.Fatalf("wrote %d frames before authentication, want 0", len(frames))
	}

	jobs, more := manager.nextAuthBatch(defaultAuthBatchSize)
	if len(jobs) != 1 || more {
		t.Fatalf("auth batch = %d, more=%t, want 1, false", len(jobs), more)
	}
	if err := conn.sendAuthRequest(jobs[0]); err != nil {
		t.Fatalf("sendAuthRequest() error = %v", err)
	}
	manager.markAuthSent(jobs[0].authID, time.Now().Add(defaultAuthTimeout))
	response, err := json.Marshal(authResponseIP{
		Data: authResponseIPData{ConntrackHash: jobs[0].authID, ConnectToken: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.handleAuthResp(0, response)

	if len(frames) != 3 {
		t.Fatalf("frame count = %d, want auth plus two data frames", len(frames))
	}
	if frames[0][1] != cmdAuthReq || frames[1][1] != cmdDataReq || frames[2][1] != cmdDataReq {
		t.Fatalf("frame commands = %02x %02x %02x", frames[0][1], frames[1][1], frames[2][1])
	}
	firstPackets, err := parseDataPayload(frames[1][2:])
	if err != nil || len(firstPackets) != 1 || !bytes.Equal(firstPackets[0], wantFirst) {
		t.Fatalf("first flushed packet was not the cached copy: packets=%v err=%v", firstPackets, err)
	}
	secondPackets, err := parseDataPayload(frames[2][2:])
	if err != nil || len(secondPackets) != 1 || !bytes.Equal(secondPackets[0], second) {
		t.Fatalf("second flushed packet mismatch: packets=%v err=%v", secondPackets, err)
	}
}

func TestBuildAuthRequestMatchesOfficialFieldOrderAndSignature(t *testing.T) {
	info := clientInfo{sidProvider: testSID, deviceID: "device", connectionID: "connection"}
	meta := packetMeta{
		proto: 17,
		srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 2},
		srcPort: 12345, dstPort: 53,
	}
	ct := &conntrack{key: meta, appID: "app", authID: 42}
	key := []byte("signing-key")

	encoded, err := buildAuthRequest(info, key, ct)
	if err != nil {
		t.Fatalf("buildAuthRequest() error = %v", err)
	}
	var signed authRequestIP
	if err := json.Unmarshal(encoded, &signed); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	signature := signed.XRequestSig
	signed.XRequestSig = ""
	unsigned, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if signature != auth.Signature(key, unsigned) {
		t.Fatalf("signature = %q, want signature of %s", signature, unsigned)
	}

	wantKeys := []string{"sid", "appId", "procHash", "url", "deviceId", "connectionId", "rcAppliedInfo", "lang", "env", "conntrackHash", "ip", "xRequestSig"}
	positions := make([]int, len(wantKeys))
	for i, key := range wantKeys {
		positions[i] = bytes.Index(unsigned, []byte(`"`+key+`"`))
		if positions[i] < 0 {
			t.Fatalf("unsigned request missing %q: %s", key, unsigned)
		}
		if i > 0 && positions[i] <= positions[i-1] {
			t.Fatalf("unsigned request field order does not match binary struct: %s", unsigned)
		}
	}
	if bytes.Contains(unsigned, []byte(`"appToken"`)) || bytes.Contains(unsigned, []byte(`"domain"`)) {
		t.Fatalf("omitempty fields unexpectedly encoded: %s", unsigned)
	}
	if !bytes.Contains(unsigned, []byte(`"rcAppliedInfo":0`)) {
		t.Fatalf("required rcAppliedInfo missing: %s", unsigned)
	}
}

func TestAuthSchedulerCollectsFlowsWithoutPerFlowWorkers(t *testing.T) {
	manager := newConntrackMgr()
	for i := 0; i < 3; i++ {
		ct := manager.getOrCreate(packetMeta{srcPort: uint16(i)}, "app")
		if err := manager.cachePacket(ct, []byte{byte(i)}); err != nil {
			t.Fatalf("cachePacket(%d) error = %v", i, err)
		}
	}
	jobs, more := manager.nextAuthBatch(2)
	if len(jobs) != 2 || !more {
		t.Fatalf("first auth batch = %d, more=%t, want 2, true", len(jobs), more)
	}
	jobs, more = manager.nextAuthBatch(2)
	if len(jobs) != 1 || more {
		t.Fatalf("second auth batch = %d, more=%t, want 1, false", len(jobs), more)
	}
	jobs, more = manager.nextAuthBatch(2)
	if len(jobs) != 0 || more {
		t.Fatalf("duplicate auth batch = %d, more=%t, want 0, false", len(jobs), more)
	}
}

func TestAuthFailureClearsOnlyFailedConntrack(t *testing.T) {
	manager := newConntrackMgr()
	conn := &l3TunnelConn{closeCh: make(chan struct{}), conntrackMgr: manager}
	failed := manager.getOrCreate(testPacketKey("failed"), "app")
	other := manager.getOrCreate(testPacketKey("other"), "app")
	if err := manager.cachePacket(failed, []byte{1}); err != nil {
		t.Fatal(err)
	}
	response, err := json.Marshal(authResponseIP{
		Code: 1, Message: "denied", Data: authResponseIPData{ConntrackHash: failed.authID},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.handleAuthResp(1, response)

	if manager.getByKey(failed.key) != nil {
		t.Fatal("failed conntrack was not removed")
	}
	if manager.getByKey(other.key) != other {
		t.Fatal("unrelated conntrack was removed")
	}
	select {
	case <-conn.closeCh:
		t.Fatal("per-flow authentication failure closed the tunnel")
	default:
	}
}

func TestAuthResponseIgnoresJSONCode(t *testing.T) {
	manager := newConntrackMgr()
	conn := &l3TunnelConn{closeCh: make(chan struct{}), conntrackMgr: manager}
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	response, err := json.Marshal(authResponseIP{
		Code: 73600007, Message: "business message",
		Data: authResponseIPData{ConntrackHash: ct.authID, ConnectToken: "token"},
	})
	if err != nil {
		t.Fatal(err)
	}

	conn.handleAuthResp(0, response)

	token, authErr, authenticated := manager.authResult(ct)
	if !authenticated || authErr != nil || token != "token" {
		t.Fatalf("auth result = token %q, err %v, authenticated %t", token, authErr, authenticated)
	}
}

func TestAuthResponseFallsBackToIPTuple(t *testing.T) {
	manager := newConntrackMgr()
	conn := &l3TunnelConn{
		closeCh: make(chan struct{}), conntrackMgr: manager,
		info:           clientInfo{sidProvider: testSID},
		writeFrameHook: func([]byte) error { return nil },
	}
	meta := packetMeta{
		proto: 17,
		srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 2},
		srcPort: 12345, dstPort: 53,
	}
	ct := manager.getOrCreate(meta, "app")
	if err := manager.cachePacket(ct, nil); err != nil {
		t.Fatal(err)
	}
	manager.nextAuthBatch(1)
	response, err := json.Marshal(authResponseIP{Data: authResponseIPData{
		ConnectToken: "token",
		IP: authIP{
			Atype: l3IPv4AddressType, Protocol: meta.proto,
			SrcAddr: netip.AddrFrom4(meta.srcIP).String(), SrcPort: meta.srcPort,
			DestAddr: netip.AddrFrom4(meta.dstIP).String(), DestPort: meta.dstPort,
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	conn.handleAuthResp(0, response)

	token, authErr, authenticated := manager.authResult(ct)
	if !authenticated || authErr != nil || token != "token" {
		t.Fatalf("auth result = token %q, err %v, authenticated %t", token, authErr, authenticated)
	}
}

func TestAuthSuccessAcceptsEmptyConnectToken(t *testing.T) {
	manager := newConntrackMgr()
	frames := make([][]byte, 0, 1)
	conn := &l3TunnelConn{
		closeCh:      make(chan struct{}),
		conntrackMgr: manager,
		info:         clientInfo{sidProvider: testSID},
		writeFrameHook: func(frame []byte) error {
			frames = append(frames, append([]byte(nil), frame...))
			return nil
		},
	}
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	packet := makeUDPPacket(12345, 53)
	if err := manager.cachePacket(ct, packet); err != nil {
		t.Fatal(err)
	}
	response, err := json.Marshal(authResponseIP{
		Data: authResponseIPData{ConntrackHash: ct.authID},
	})
	if err != nil {
		t.Fatal(err)
	}

	conn.handleAuthResp(0, response)

	token, authErr, authenticated := manager.authResult(ct)
	if !authenticated || authErr != nil || token != "" {
		t.Fatalf("auth result = token %q, err %v, authenticated %t", token, authErr, authenticated)
	}
	if len(frames) != 1 || len(frames[0]) < 3 || frames[0][1] != cmdDataReq || frames[0][2] != 0 {
		t.Fatalf("empty-token data frames = %x", frames)
	}
}

func TestAuthResponsePreservesConnectTokenBytes(t *testing.T) {
	manager := newConntrackMgr()
	var frame []byte
	conn := &l3TunnelConn{
		closeCh:      make(chan struct{}),
		conntrackMgr: manager,
		info:         clientInfo{sidProvider: testSID},
		writeFrameHook: func(data []byte) error {
			frame = append([]byte(nil), data...)
			return nil
		},
	}
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	if err := manager.cachePacket(ct, makeUDPPacket(12345, 53)); err != nil {
		t.Fatal(err)
	}
	response, err := json.Marshal(authResponseIP{
		Data: authResponseIPData{ConntrackHash: ct.authID, ConnectToken: " token "},
	})
	if err != nil {
		t.Fatal(err)
	}

	conn.handleAuthResp(0, response)

	if len(frame) < 3 || frame[2] != 7 || string(frame[3:10]) != " token " {
		t.Fatalf("encoded token was altered: %x", frame)
	}
}

func TestPendingPacketCacheMatchesBinaryLimitAndAuthTimeoutRetries(t *testing.T) {
	manager := newConntrackMgr()
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	meta := ct.key
	packet := make([]byte, 300)
	for i := 0; i < defaultPendingPacketLimit; i++ {
		packet[0] = byte(i)
		if err := manager.cachePacket(ct, packet); err != nil {
			t.Fatalf("cachePacket(%d) error = %v", i, err)
		}
	}
	if err := manager.cachePacket(ct, []byte{0xff}); !errors.Is(err, errPendingPacketCacheFull) {
		t.Fatalf("cachePacket() error = %v, want cache full", err)
	}
	conn := &l3TunnelConn{conntrackMgr: manager}
	if err := conn.WritePacket(meta, "app", []byte{0xff}); !errors.Is(err, errPendingPacketCacheFull) {
		t.Fatalf("WritePacket() = %v, want the cache-full status", err)
	}
	data := &DataPlane{groups: map[string]*l3Group{"group": {conn: conn}}}
	if err := data.writePacket([]byte{0xff}, meta, "app", "group"); err != nil {
		t.Fatalf("auth backpressure should not abort the link: %v", err)
	}
	if dropped := data.packetDrops.totals[l3DropAuthQueueFull].Load(); dropped != 1 {
		t.Fatalf("auth queue drop count = %d, want 1", dropped)
	}
	other := manager.getOrCreate(testPacketKey("other"), "app")
	jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
	if len(jobs) != 1 {
		t.Fatalf("auth jobs = %d, want 1", len(jobs))
	}
	deadline := time.Unix(100, 0)
	for attempt := 1; attempt < defaultAuthMaxAttempts; attempt++ {
		manager.markAuthSent(ct.authID, deadline)
		manager.expireAuth(deadline, errL3TunnelAuthTimeout)
		if manager.getByKey(ct.key) != ct {
			t.Fatalf("attempt %d removed retryable conntrack", attempt)
		}
		jobs, _ = manager.nextAuthBatch(defaultAuthBatchSize)
		if len(jobs) != 1 || jobs[0] != ct {
			t.Fatalf("attempt %d retry jobs = %v, want conntrack", attempt, jobs)
		}
	}
	manager.markAuthSent(ct.authID, deadline)
	manager.expireAuth(deadline, errL3TunnelAuthTimeout)
	if manager.getByKey(ct.key) != nil {
		t.Fatal("timed out conntrack was not removed")
	}
	if manager.getByKey(other.key) != other {
		t.Fatal("auth timeout removed an unrelated conntrack")
	}
}

func TestAuthServerBusyWaitsBeforeRetry(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	if err := manager.cachePacket(ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
	manager.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
	conn := &l3TunnelConn{closeCh: make(chan struct{}), authWake: make(chan struct{}, 1), conntrackMgr: manager}
	response, err := json.Marshal(authResponseIP{
		Data: authResponseIPData{ConntrackHash: ct.authID},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.handleAuthResp(authRetryStatusMin, response)

	jobs, _ = manager.nextAuthBatch(defaultAuthBatchSize)
	if len(jobs) != 0 {
		t.Fatalf("immediate retry jobs = %d, want 0", len(jobs))
	}
	now = now.Add(defaultAuthRetryWait)
	jobs, _ = manager.nextAuthBatch(defaultAuthBatchSize)
	if len(jobs) != 1 || jobs[0] != ct {
		t.Fatalf("delayed retry jobs = %v, want conntrack", jobs)
	}
}

func TestAuthStatus84RetriesImmediately(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	if err := manager.cachePacket(ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
	if len(jobs) != 1 {
		t.Fatalf("initial auth jobs = %d, want 1", len(jobs))
	}
	manager.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
	conn := &l3TunnelConn{closeCh: make(chan struct{}), authWake: make(chan struct{}, 1), conntrackMgr: manager}
	response, err := json.Marshal(authResponseIP{
		Data: authResponseIPData{ConntrackHash: ct.authID},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.handleAuthResp(authImmediateRetryStatus, response)

	jobs, _ = manager.nextAuthBatch(defaultAuthBatchSize)
	if len(jobs) != 1 || jobs[0] != ct {
		t.Fatalf("immediate retry jobs = %v, want conntrack", jobs)
	}
	select {
	case <-conn.authWake:
	default:
		t.Fatal("immediate retry did not wake auth scheduler")
	}
}

func TestAuthBusyReplyBeforeWriteReturnsKeepsBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	if err := manager.cachePacket(ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	manager.nextAuthBatch(1)
	// The gateway can respond while the write goroutine is still in Write.
	if !manager.retryAuth(ct.authID, defaultAuthRetryWait) {
		t.Fatal("retry did not accept pending flow")
	}
	manager.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
	now = now.Add(defaultAuthTimeout)
	manager.expireAuth(now, errL3TunnelAuthTimeout)
	if batch, _ := manager.nextAuthBatch(1); len(batch) != 0 || ct.authTimeouts != 0 {
		t.Fatal("late write completion replaced gateway backoff with a timeout")
	}
}

func TestAuthServerRetriesDoNotConsumeTimeoutBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	if err := manager.cachePacket(ct, []byte{1}); err != nil {
		t.Fatal(err)
	}

	for attempt := 0; attempt < defaultAuthMaxAttempts+1; attempt++ {
		jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
		if len(jobs) != 1 || jobs[0] != ct {
			t.Fatalf("server retry %d jobs = %v, want conntrack", attempt, jobs)
		}
		manager.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
		if !manager.retryAuth(ct.authID, 0) {
			t.Fatalf("server retry %d exhausted timeout budget", attempt)
		}
	}
	if ct.authTimeouts != 0 {
		t.Fatalf("auth timeouts after server retries = %d, want 0", ct.authTimeouts)
	}
}

func TestAuthRetryStatusesRecoverAfterRepeatedBusyResponses(t *testing.T) {
	for status := byte(authRetryStatusMin); status <= authRetryStatusMax; status++ {
		t.Run(fmt.Sprintf("status_%02x", status), func(t *testing.T) {
			now := time.Unix(1000, 0)
			manager := newConntrackMgr()
			manager.now = func() time.Time { return now }
			ct := manager.getOrCreate(testPacketKey("flow"), "app")
			packet := makeUDPPacket(12345, 53)
			if err := manager.cachePacket(ct, packet); err != nil {
				t.Fatal(err)
			}
			var frames [][]byte
			conn := &l3TunnelConn{
				closeCh:      make(chan struct{}),
				authWake:     make(chan struct{}, 1),
				conntrackMgr: manager,
				info:         clientInfo{sidProvider: testSID},
				writeFrameHook: func(frame []byte) error {
					frames = append(frames, append([]byte(nil), frame...))
					return nil
				},
			}
			response, err := json.Marshal(authResponseIP{
				Data: authResponseIPData{ConntrackHash: ct.authID},
			})
			if err != nil {
				t.Fatal(err)
			}

			for attempt := 0; attempt < defaultAuthMaxAttempts+1; attempt++ {
				jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
				if len(jobs) != 1 || jobs[0] != ct {
					t.Fatalf("busy response %d auth jobs = %v, want conntrack", attempt, jobs)
				}
				manager.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
				conn.handleAuthResp(status, response)
				if jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize); len(jobs) != 0 {
					t.Fatalf("busy response %d retried before 10s: %v", attempt, jobs)
				}
				now = now.Add(defaultAuthRetryWait)
			}
			if ct.authTimeouts != 0 {
				t.Fatalf("busy responses consumed %d timeout attempts", ct.authTimeouts)
			}

			jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
			if len(jobs) != 1 || jobs[0] != ct {
				t.Fatalf("recovery auth jobs = %v, want conntrack", jobs)
			}
			manager.markAuthSent(ct.authID, now.Add(defaultAuthTimeout))
			success, err := json.Marshal(authResponseIP{
				Data: authResponseIPData{ConntrackHash: ct.authID, ConnectToken: "connect-token"},
			})
			if err != nil {
				t.Fatal(err)
			}
			conn.handleAuthResp(0, success)
			if len(frames) != 1 || !bytes.Contains(frames[0], []byte("connect-token")) || !bytes.HasSuffix(frames[0], packet) {
				t.Fatalf("recovery frames = % X, want cached packet with token", frames)
			}
		})
	}
}

func TestAuthServerRetryPreservesConsumedTimeoutBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("flow"), "app")
	if err := manager.cachePacket(ct, []byte{1}); err != nil {
		t.Fatal(err)
	}

	jobs, _ := manager.nextAuthBatch(defaultAuthBatchSize)
	manager.markAuthSent(jobs[0].authID, now)
	manager.expireAuth(now, errL3TunnelAuthTimeout)
	jobs, _ = manager.nextAuthBatch(defaultAuthBatchSize)
	manager.markAuthSent(jobs[0].authID, now.Add(defaultAuthTimeout))
	if !manager.retryAuth(ct.authID, 0) {
		t.Fatal("server retry was rejected")
	}
	if ct.authTimeouts != 1 {
		t.Fatalf("auth timeouts after server retry = %d, want 1", ct.authTimeouts)
	}
}

func TestAuthRetryStatusBounds(t *testing.T) {
	for status := byte(authRetryStatusMin); status <= authRetryStatusMax; status++ {
		if !isRetryableAuthStatus(status) {
			t.Fatalf("outer retry status 0x%02x was not treated as retryable", status)
		}
	}
	if isRetryableAuthStatus(authRetryStatusMin-1) || isRetryableAuthStatus(authRetryStatusMax+1) {
		t.Fatal("status outside the binary retry range was treated as retryable")
	}
}

func TestTCPConntrackUsesDirectionalStateTimeouts(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("tcp"), "app")

	manager.observePacket(ct.key, makeTCPPacketWithSeq(header.TCPFlagSyn, 100, 0), false)
	if got := ct.expiresAt.Sub(now); got != tcpOutboundSynTTL {
		t.Fatalf("SYN timeout = %s, want %s", got, tcpOutboundSynTTL)
	}
	manager.observePacket(ct.key, makeTCPPacketWithSeq(header.TCPFlagSyn|header.TCPFlagAck, 200, 101), true)
	if got := ct.expiresAt.Sub(now); got != tcpSynAckTTL {
		t.Fatalf("SYN-ACK timeout = %s, want %s", got, tcpSynAckTTL)
	}
	manager.observePacket(ct.key, makeTCPPacketWithSeq(header.TCPFlagAck, 101, 201), false)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("established timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.observePacket(ct.key, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), false)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("first FIN timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.observePacket(ct.key, makeTCPPacket(header.TCPFlagAck), true)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("FIN ACK timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.observePacket(ct.key, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), true)
	if got := ct.expiresAt.Sub(now); got != tcpOutboundFirstClosedTTL {
		t.Fatalf("closed timeout = %s, want %s", got, tcpOutboundFirstClosedTTL)
	}
}

func TestTCPResetUsesCleanupTimeout(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("tcp"), "app")
	manager.observePacket(ct.key, makeTCPPacket(header.TCPFlagRst), true)
	if manager.getByKey(ct.key) != ct {
		t.Fatal("RST removed conntrack before cleanup timeout")
	}
	if got := ct.expiresAt.Sub(now); got != tcpResetTTL {
		t.Fatalf("RST timeout = %s, want %s", got, tcpResetTTL)
	}
}

func TestInboundTCPHandshakeAndCloseTimeouts(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(testPacketKey("tcp"), "app")

	manager.observePacket(ct.key, makeTCPPacketWithSeq(header.TCPFlagSyn, 300, 0), true)
	if got := ct.expiresAt.Sub(now); got != tcpInboundSynTTL {
		t.Fatalf("inbound SYN timeout = %s, want %s", got, tcpInboundSynTTL)
	}
	manager.observePacket(ct.key, makeTCPPacketWithSeq(header.TCPFlagSyn|header.TCPFlagAck, 400, 301), false)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("inbound established timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.observePacket(ct.key, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), true)
	manager.observePacket(ct.key, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), false)
	if got := ct.expiresAt.Sub(now); got != tcpInboundFirstClosedTTL {
		t.Fatalf("inbound-first close timeout = %s, want %s", got, tcpInboundFirstClosedTTL)
	}
}

func TestIncomingPacketRefreshesReverseConntrack(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	outgoing := makeUDPPacket(12345, 53)
	meta, err := buildPacketMeta(outgoing)
	if err != nil {
		t.Fatal(err)
	}
	ct := manager.getOrCreate(meta, "app")
	now = now.Add(time.Minute)

	incoming := header.IPv4(makeUDPPacket(53, 12345))
	incoming.SetSourceAddress(tcpip.AddrFrom4(meta.dstIP))
	incoming.SetDestinationAddress(tcpip.AddrFrom4(meta.srcIP))
	conn := &l3TunnelConn{conntrackMgr: manager}
	conn.refreshIncomingConntrack(incoming)

	manager.mu.Lock()
	expiresAt := ct.expiresAt
	manager.mu.Unlock()
	if want := now.Add(udpConntrackTTL); !expiresAt.Equal(want) {
		t.Fatalf("expiresAt = %v, want %v", expiresAt, want)
	}
}

func TestConntrackKeyIncludesTransportProtocol(t *testing.T) {
	meta := packetMeta{
		proto: int(header.TCPProtocolNumber),
		srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 1},
		srcPort: 12345, dstPort: 443,
	}
	tcpKey := meta
	meta.proto = int(header.UDPProtocolNumber)
	udpKey := meta
	if tcpKey == udpKey {
		t.Fatalf("TCP and UDP conntrack keys collided: %+v", tcpKey)
	}
}

func TestL3LinkSynchronizesCurrentAndFutureVIPs(t *testing.T) {
	current := net.IPv4(192, 0, 2, 2)
	next := net.IPv4(192, 0, 2, 3)
	tunnel := &DataPlane{vip: current.To4()}
	link := tunnel.NewL3Conn(nil)
	defer link.Close()

	var observed []net.IP
	if err := link.AttachIPUpdates(func(ip net.IP) error {
		observed = append(observed, ip)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tunnel.vipMu.Lock()
	tunnel.updateVIPLocked([]net.IP{next})
	tunnel.vipMu.Unlock()
	if len(observed) != 2 || !observed[0].Equal(current) || !observed[1].Equal(next) {
		t.Fatalf("applied VIPs = %v, want %v and %v", observed, current, next)
	}
}

func TestUpdateVIPAppliesIPv4ToTunnelAndClient(t *testing.T) {
	tunnel := &DataPlane{vip: net.IPv4(192, 0, 2, 1).To4()}
	var applied net.IP
	tunnel.applyVIP = func(ip net.IP) error {
		applied = append(net.IP(nil), ip...)
		return nil
	}
	ips := []net.IP{net.ParseIP("2001:db8::1"), net.IPv4(198, 51, 100, 7)}

	tunnel.vipMu.Lock()
	tunnel.updateVIPLocked(ips)
	tunnel.vipMu.Unlock()
	ips[1][len(ips[1])-1] = 99

	got, err := tunnel.IP()
	if err != nil {
		t.Fatal(err)
	}
	want := net.IPv4(198, 51, 100, 7)
	if !got.Equal(want) || !applied.Equal(want) {
		t.Fatalf("active VIP client=%s stack=%s, want %s", got, applied, want)
	}
}

func TestUpdateVIPKeepsOldAddressWhenStackRejectsUpdate(t *testing.T) {
	oldIP := net.IPv4(192, 0, 2, 1)
	tunnel := &DataPlane{vip: oldIP.To4(), applyVIP: func(net.IP) error { return errors.New("apply failed") }}

	tunnel.vipMu.Lock()
	tunnel.updateVIPLocked([]net.IP{net.IPv4(198, 51, 100, 7)})
	tunnel.vipMu.Unlock()
	got, err := tunnel.IP()
	if err != nil || !got.Equal(oldIP) {
		t.Fatalf("rejected update changed client=%s err=%v", got, err)
	}
}

func TestExtractVIPsUsesOnlyProtocolFields(t *testing.T) {
	payload := []byte(`{"code":0,"data":{"vip":"198.51.100.7","vip6":"2001:db8::7","gateway":"203.0.113.1"}}`)
	ips := extractVIPs(payload)
	if len(ips) != 2 || !ips[0].Equal(net.IPv4(198, 51, 100, 7)) || !ips[1].Equal(net.ParseIP("2001:db8::7")) {
		t.Fatalf("extractVIPs() = %v", ips)
	}
}

func TestInitialVIPHeaderValidation(t *testing.T) {
	tests := []struct {
		name   string
		header []byte
		length int
		ok     bool
	}{
		{name: "IPv4", header: []byte{l3Version, 0x00, 0x00, 0x01}, length: 6, ok: true},
		{name: "IPv6", header: []byte{l3Version, 0x00, 0x00, 0x04}, length: 18, ok: true},
		{name: "dual stack", header: []byte{l3Version, 0x00, 0x00, 0x05}, length: 22, ok: true},
		{name: "wrong version", header: []byte{0x04, 0x00, 0x00, 0x01}},
		{name: "failed status", header: []byte{l3Version, 0x05, 0x00, 0x01}},
		{name: "nonzero response flag", header: []byte{l3Version, 0x00, 0x01, 0x01}, length: 6, ok: true},
		{name: "unknown type", header: []byte{l3Version, 0x00, 0x00, 0xff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			length, err := parseInitialVIPHeader(tt.header)
			if (err == nil) != tt.ok || length != tt.length {
				t.Fatalf("parseInitialVIPHeader() = %d, %v", length, err)
			}
		})
	}
}

func makeTCPPacket(flags header.TCPFlags) []byte {
	return makeTCPPacketWithSeq(flags, 0, 0)
}

func makeTCPPacketWithSeq(flags header.TCPFlags, sequence, acknowledgment uint32) []byte {
	packet := make(header.IPv4, header.IPv4MinimumSize+header.TCPMinimumSize)
	packet.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), Protocol: uint8(header.TCPProtocolNumber)})
	tcpPacket := header.TCP(packet.Payload())
	tcpPacket.SetSequenceNumber(sequence)
	tcpPacket.SetAckNumber(acknowledgment)
	tcpPacket.SetDataOffset(header.TCPMinimumSize)
	tcpPacket.SetFlags(uint8(flags))
	return packet
}

func makeUDPPacket(srcPort, dstPort uint16) []byte {
	packet := make(header.IPv4, header.IPv4MinimumSize+header.UDPMinimumSize)
	packet.Encode(&header.IPv4Fields{TotalLength: uint16(len(packet)), Protocol: uint8(header.UDPProtocolNumber)})
	packet.SetSourceAddress(tcpip.AddrFrom4([4]byte{192, 0, 2, 1}))
	packet.SetDestinationAddress(tcpip.AddrFrom4([4]byte{198, 51, 100, 1}))
	udpPacket := header.UDP(packet.Payload())
	udpPacket.SetSourcePort(srcPort)
	udpPacket.SetDestinationPort(dstPort)
	udpPacket.SetLength(header.UDPMinimumSize)
	return packet
}

func testPacketKey(name string) packetMeta {
	var key packetMeta
	copy(key.srcIP[:], name)
	return key
}

func stringKey(value int) string {
	var buf [20]byte
	n := len(buf)
	for {
		n--
		buf[n] = byte('0' + value%10)
		value /= 10
		if value == 0 {
			return string(buf[n:])
		}
	}
}

type trackingNetConn struct {
	closed     chan struct{}
	closeOnce  sync.Once
	deadlineMu sync.Mutex
	deadlines  []time.Time
}

func (*trackingNetConn) Read([]byte) (int, error)      { return 0, io.EOF }
func (c *trackingNetConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *trackingNetConn) Close() error                { c.closeOnce.Do(func() { close(c.closed) }); return nil }
func (*trackingNetConn) LocalAddr() net.Addr           { return &net.TCPAddr{} }
func (*trackingNetConn) RemoteAddr() net.Addr          { return &net.TCPAddr{} }
func (c *trackingNetConn) SetDeadline(deadline time.Time) error {
	c.deadlineMu.Lock()
	c.deadlines = append(c.deadlines, deadline)
	c.deadlineMu.Unlock()
	return nil
}
func (*trackingNetConn) SetReadDeadline(time.Time) error  { return nil }
func (*trackingNetConn) SetWriteDeadline(time.Time) error { return nil }

func (c *trackingNetConn) recordedDeadlines() []time.Time {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	return append([]time.Time(nil), c.deadlines...)
}

func TestConntrackSharedPendingBudget(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"one": "node:443", "two": "node:443"}})
	tunnel := &DataPlane{setup: TransportSetup{ctx: client.Context(), snapshot: client.snapshot}, closeCh: make(chan struct{})}
	defer tunnel.Close()
	tunnel.connect = func(_ context.Context, _ string, manager *conntrackMgr) (*l3TunnelConn, error) {
		return &l3TunnelConn{
			tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
			closeCh: make(chan struct{}), conntrackMgr: manager,
		}, nil
	}
	firstConn, err := tunnel.getConn("one")
	if err != nil {
		t.Fatal(err)
	}
	secondConn, err := tunnel.getConn("two")
	if err != nil {
		t.Fatal(err)
	}
	first, second := firstConn.conntrackMgr, secondConn.conntrackMgr
	if first == second {
		t.Fatal("node groups shared a conntrack manager")
	}
	firstFlow := first.getOrCreate(testPacketKey("first"), "app")
	secondFlow := second.getOrCreate(testPacketKey("second"), "app")
	if err := first.cachePacket(firstFlow, make([]byte, maxPendingBytes)); err != nil {
		t.Fatal(err)
	}
	if err := second.cachePacket(secondFlow, []byte{1}); !errors.Is(err, errPendingPacketCacheFull) {
		t.Fatalf("cache beyond shared budget: %v", err)
	}
	first.completeAuth(firstFlow.authID, "token", nil)
	if err := second.cachePacket(secondFlow, []byte{1}); err != nil {
		t.Fatal(err)
	}
	second.close()
	if got := tunnel.pendingBytes.Load(); got != 0 {
		t.Fatalf("reserved %d bytes after flush and eviction", got)
	}
}

func TestAuthBatchContinuesOnReplacementConnection(t *testing.T) {
	manager := newConntrackMgr()
	var flows []*conntrack
	for _, key := range []string{"first", "second", "third"} {
		ct := manager.getOrCreate(testPacketKey(key), "app")
		flows = append(flows, ct)
		if err := manager.cachePacket(ct, []byte(key)); err != nil {
			t.Fatal(err)
		}
	}
	writes := 0
	conn := &l3TunnelConn{
		tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
		closeCh: make(chan struct{}), conntrackMgr: manager,
		info: clientInfo{sidProvider: testSID},
		writeFrameHook: func([]byte) error {
			writes++
			if writes == 2 {
				return net.ErrClosed
			}
			return nil
		},
	}
	if conn.dispatchPendingAuth() {
		t.Fatal("failed batch left transport running")
	}
	var retried []uint64
	replacement := &l3TunnelConn{conntrackMgr: manager, info: clientInfo{sidProvider: testSID}, writeFrameHook: func(frame []byte) error {
		var req authRequestIP
		if err := json.Unmarshal(frame[4:], &req); err != nil {
			t.Fatal(err)
		}
		retried = append(retried, req.ConntrackHash)
		return nil
	}}
	if !replacement.dispatchPendingAuth() || len(retried) != 2 || retried[0] != flows[1].authID || retried[1] != flows[2].authID {
		t.Fatalf("retried auth IDs %v", retried)
	}
	manager.completeAuth(flows[0].authID, "token", nil)
	for range defaultAuthMaxAttempts {
		manager.expireAuth(time.Now().Add(time.Hour), errL3TunnelAuthTimeout)
	}
	if !flows[0].authDeadline.IsZero() || manager.getByID(flows[0].authID) != flows[0] {
		t.Fatal("successful authentication retained its old deadline")
	}
}

func TestAuthTupleRequiresUniqueProtocolMatch(t *testing.T) {
	manager := newConntrackMgr()
	meta := packetMeta{srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{192, 0, 2, 2}, srcPort: 12345, dstPort: 443}
	var tcp *conntrack
	for _, proto := range []int{6, 17} {
		meta.proto = proto
		flow := manager.getOrCreate(meta, "app")
		if err := manager.cachePacket(flow, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if proto == 6 {
			tcp = flow
		}
	}
	manager.nextAuthBatch(2)
	tuple := authIP{Atype: l3IPv4AddressType, SrcAddr: netip.AddrFrom4(meta.srcIP).String(), DestAddr: netip.AddrFrom4(meta.dstIP).String(), SrcPort: meta.srcPort, DestPort: meta.dstPort}
	if manager.getByAuthResponseIP(tuple) != nil {
		t.Fatal("ambiguous response matched a flow")
	}
	tuple.Protocol = 6
	if manager.getByAuthResponseIP(tuple) != tcp {
		t.Fatal("TCP response did not match the TCP flow")
	}
	conn := &l3TunnelConn{conntrackMgr: manager}
	response, err := json.Marshal(authResponseIP{Data: authResponseIPData{IP: tuple, ConntrackHash: tcp.authID + 100, ConnectToken: "stale"}})
	if err != nil {
		t.Fatal(err)
	}
	conn.handleAuthResp(0, response)
	if _, _, complete := manager.authResult(tcp); complete {
		t.Fatal("a response for an unknown request ID authenticated a different flow")
	}
}

func TestOutboundFragmentsUseFirstFragmentRoute(t *testing.T) {
	first := header.IPv4(makeUDPPacket(12345, 53))
	first.SetFlagsFragmentOffset(header.IPv4FlagMoreFragments, 0)
	header.UDP(first.Payload()).SetLength(9)
	last := append(header.IPv4(nil), first[:21]...)
	last.SetFlagsFragmentOffset(0, 8)
	last.SetTotalLength(uint16(len(last)))

	manager := newConntrackMgr()
	conn := &l3TunnelConn{conntrackMgr: manager}
	tunnel := &DataPlane{groups: map[string]*l3Group{"campus": {conn: conn}}}
	link := tunnel.NewL3Conn(func(_ net.IP, protocol string, port int) (L3Route, bool) {
		return L3Route{AppID: "dns", NodeGroupID: "campus"}, protocol == "udp" && port == 53
	})
	if err := link.processIPV4(first); err != nil {
		t.Fatal(err)
	}
	// Simulate the outbound stack releasing and reusing the first packet.
	clear(first)
	route, ok := tunnel.fragmentFor(last, false)
	if !ok || route.meta.srcIP != [4]byte(last.SourceAddressSlice()) ||
		route.meta.dstIP != [4]byte(last.DestinationAddressSlice()) {
		t.Fatal("retained fragment metadata borrowed the first packet")
	}
	if err := link.processIPV4(last); err != nil {
		t.Fatal(err)
	}
	jobs, _ := manager.nextAuthBatch(10)
	if len(jobs) != 1 || jobs[0].appID != "dns" || len(jobs[0].pending) != 2 || !bytes.Equal(jobs[0].pending[1], last) {
		t.Fatalf("fragments were not queued together on the selected flow: %v", jobs)
	}
	if _, err := buildPacketMeta(last); err == nil {
		t.Fatal("tail fragment provided transport metadata")
	}
	conn.refreshIncomingConntrack(last)
	if len(tunnel.fragments) != 0 {
		t.Fatal("completed datagram retained a fragment route")
	}
}

func TestReconnectForegroundBoundAndHealthyGroup(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"offline": "offline:443"}})
	healthy := &l3TunnelConn{closeCh: make(chan struct{}), tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}), conntrackMgr: newConntrackMgr()}
	tunnel := &DataPlane{setup: TransportSetup{ctx: client.Context(), snapshot: client.snapshot}, closeCh: make(chan struct{}), groups: map[string]*l3Group{"healthy": {conn: healthy}}, reconnectInterval: time.Millisecond}
	defer tunnel.Close()
	firstAttempt := make(chan struct{})
	retry := make(chan struct{})
	var calls atomic.Int32
	tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		switch calls.Add(1) {
		case 1:
			close(firstAttempt)
		case 2:
			close(retry)
		}
		return nil, io.EOF
	}
	packet := makeUDPPacket(12345, 53)
	meta, err := buildPacketMeta(packet)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- tunnel.writePacket(packet, meta, "app", "offline") }()
	<-firstAttempt
	if err := tunnel.writePacket(packet, meta, "app", "healthy"); err != nil {
		t.Fatal(err)
	}
	if healthy.conntrackMgr.getByKey(meta) == nil {
		t.Fatal("healthy group did not queue its packet")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("foreground write did not finish")
	}
	<-retry
	if got := tunnel.packetDrops.totals[l3DropConnectWait].Load(); got != 1 {
		t.Fatalf("unavailable group drop count = %d, want 1", got)
	}
	tunnel.connsMu.Lock()
	defer tunnel.connsMu.Unlock()
	if tunnel.groups["offline"].connecting == nil {
		t.Fatal("foreground timeout stopped background retries")
	}
}

func BenchmarkConntrackHit(b *testing.B) {
	for _, size := range []int{1, 128, 1024, 8192} {
		b.Run(stringKey(size), func(b *testing.B) {
			manager := newConntrackMgr()
			now := time.Now()
			manager.now = func() time.Time { return now }
			for i := range size {
				manager.getOrCreate(packetMeta{srcPort: uint16(i)}, "app")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				manager.getOrCreate(packetMeta{}, "app")
			}
		})
	}
}

func parseDataPayload(payload []byte) ([][]byte, error) {
	if len(payload) < 4 {
		return nil, fmt.Errorf("payload too short")
	}
	tokenLen := int(payload[0])
	idx := 1 + tokenLen
	if len(payload) < idx+3 {
		return nil, fmt.Errorf("payload token overflow")
	}
	idx += 2 // reserved
	count := int(payload[idx])
	idx++

	packets := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		if idx+2 > len(payload) {
			return nil, fmt.Errorf("packet length overflow")
		}
		plen := int(binary.BigEndian.Uint16(payload[idx : idx+2]))
		idx += 2
		if idx+plen > len(payload) {
			return nil, fmt.Errorf("packet data overflow")
		}
		pkt := make([]byte, plen)
		copy(pkt, payload[idx:idx+plen])
		idx += plen
		packets = append(packets, pkt)
	}
	return packets, nil
}

func (m *conntrackMgr) getByKey(key packetMeta) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byKey[key]
}
