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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func (m *conntrackMgr) getOrCreate(epoch uint64, key packetMeta, appID string) *conntrack {
	return m.trackPacketObserved(epoch, key, appID, packetObservation{}, false)
}

func testSID() (sessionTicket, error) { return sessionTicket{sid: "sid"}, nil }

func newSessionTestClient() *Control {
	client := NewControl(ControlOptions{})
	client.setSessionSID("sid", nil)
	return client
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

func TestCloseDrainsIncomingPackets(t *testing.T) {
	plane := newTestPlane(t, time.Hour)
	plane.dataChan <- buffer.NewViewWithData(makeUDPPacket(12345, 53))
	plane.Close()
	if len(plane.dataChan) != 0 {
		t.Fatal("closed plane retained packets")
	}
}

func newTestPlane(t *testing.T, interval time.Duration) *DataPlane {
	client := newSessionTestClient()
	t.Cleanup(client.Close)
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "node:443"}})
	tunnel := testDataPlane(client)
	tunnel.dataChan = make(chan *buffer.View, 1)
	tunnel.reconnectInterval = interval
	t.Cleanup(tunnel.Close)
	return tunnel
}

func testDataPlane(client *Control) *DataPlane {
	return NewDataPlane(context.Background(), &TransportSetup{updates: client.updates})
}

func newTestL3Conn(manager *conntrackMgr) *l3TunnelConn {
	return &l3TunnelConn{
		tlsConn:      tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
		incoming:     make(chan *buffer.View),
		closeCh:      make(chan struct{}),
		conntrackMgr: manager,
		info:         clientInfo{sidProvider: testSID},
	}
}

func TestGetConnCoalescesConcurrentConnects(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tunnel := newTestPlane(t, time.Millisecond)
		release := make(chan struct{})
		want := newTestL3Conn(newConntrackMgr())
		var calls atomic.Int32
		tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
			calls.Add(1)
			<-release
			return want, nil
		}
		for range 16 {
			go func() {
				if got, err := tunnel.getConn("group"); got != want || err != nil {
					t.Errorf("getConn() = %p, %v, want %p, nil", got, err, want)
				}
			}()
		}
		synctest.Wait()
		close(release)
		synctest.Wait()
		if got := calls.Load(); got != 1 {
			t.Fatalf("connect calls = %d, want 1", got)
		}
	})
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

func TestTunnelReconnectUsesFixedIntervalUntilSuccessAndSharesResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = 10 * time.Millisecond
		tunnel := newTestPlane(t, interval)
		want := newTestL3Conn(newConntrackMgr())
		last := time.Now()
		calls := 0
		tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
			calls++
			if elapsed := time.Since(last); elapsed != interval {
				t.Errorf("retry delay %d = %s, want %s", calls, elapsed, interval)
			}
			last = time.Now()
			if calls == 2 && tunnel.Stats().UnavailableGroups != 1 {
				t.Error("failed group was not reported during retry")
			}
			if calls <= 6 {
				return nil, net.ErrClosed
			}
			return want, nil
		}
		old := newTestL3Conn(newConntrackMgr())
		tunnel.groups["group"] = &l3Group{conn: old, manager: old.conntrackMgr}
		tunnel.retireConn("group", old)
		got, err := tunnel.getConn("group")
		if err != nil || got != want {
			t.Fatalf("getConn() = %p, %v, want %p, nil", got, err, want)
		}
		if got := tunnel.Stats().ReconnectAttempts; got != 7 {
			t.Fatalf("got %d reconnect attempts", got)
		}
		if calls != 7 || tunnel.Stats().UnavailableGroups != 0 {
			t.Fatalf("calls = %d, unavailable = %d", calls, tunnel.Stats().UnavailableGroups)
		}
	})
}

func TestTunnelReconnectStopsWhenTunnelCloses(t *testing.T) {
	tunnel := newTestPlane(t, time.Hour)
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
	tunnel := newTestPlane(t, time.Millisecond)
	var calls atomic.Int32
	var first, second *l3TunnelConn
	tunnel.connect = func(_ context.Context, _ string, manager *conntrackMgr) (*l3TunnelConn, error) {
		conn := newTestL3Conn(manager)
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
	ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
	ct.authStarted = true
	manager.completeAuth(manager.epoch, ct.authID, "connect-token", nil)

	tunnel.retireConn("group", conn)
	reconnected, err := tunnel.getConn("group")
	if err != nil {
		t.Fatal(err)
	}
	if first != conn || second != reconnected || calls.Load() != 2 {
		t.Fatalf("connections = first %p second %p calls %d", first, second, calls.Load())
	}
	if got := tunnel.Stats(); got.TrackedFlows != 1 || got.ReconnectAttempts != 1 {
		t.Fatalf("flow lost or double counted after reconnect: %+v", got)
	}
	if reconnected.conntrackMgr != manager {
		t.Fatal("reconnect replaced the node group's conntrack manager")
	}
	if manager.getByKey(ct.key) != ct {
		t.Fatal("reconnect replaced the authenticated conntrack")
	}
	if token, authErr, authenticated := manager.authResult(manager.epoch, ct); !authenticated || authErr != nil || token != "connect-token" {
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
	if got := tunnel.Stats(); got.TrackedFlows != 0 {
		t.Fatalf("flows after close: %+v", got)
	}
	if !closedAfterTunnelClose {
		t.Fatal("tunnel close did not close the shared conntrack manager")
	}
}

func TestTunnelRecoversFromReadAndHeartbeatFailures(t *testing.T) {
	for _, test := range []struct {
		name  string
		input []byte
	}{
		{"TLS EOF", []byte{}},
		{"unknown version", []byte{0xff, cmdDataResp}},
		{"unknown command", []byte{l3Version, 0x92}},
		{"late tunnel auth", []byte{0x53, 0, 0, 0}},
		{"truncated frame", []byte{l3Version, cmdDataResp, 0, 4, 0x45}},
		{"heartbeat lost", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tunnel := newTestPlane(t, time.Millisecond)
				manager := newConntrackMgr()
				oldConn := newTestL3Conn(manager)
				tunnel.groups = map[string]*l3Group{"group": {conn: oldConn, manager: manager}}
				reconnected := make(chan *l3TunnelConn, 1)
				tunnel.connect = func(_ context.Context, _ string, got *conntrackMgr) (*l3TunnelConn, error) {
					conn := newTestL3Conn(got)
					reconnected <- conn
					return conn, nil
				}

				if test.input == nil {
					atomic.StoreInt32(&oldConn.heartbeatMisses, defaultHeartbeatMissLimit)
					go oldConn.heartbeatLoop()
				} else {
					oldConn.reader = bufio.NewReader(bytes.NewReader(test.input))
				}
				go tunnel.runConn("group", oldConn)
				select {
				case newConn := <-reconnected:
					if newConn.conntrackMgr != manager {
						t.Fatal("recovery replaced conntrack manager")
					}
				case <-time.After(defaultHeartbeatInterval + time.Second):
					t.Fatal("failure did not establish a replacement tunnel")
				}
			})
		})
	}
}

func TestTunnelRecoversFromDataWriteFailure(t *testing.T) {
	tunnel := newTestPlane(t, time.Millisecond)
	manager := newConntrackMgr()
	packet := header.IPv4(makeUDPPacket(12345, 53))
	meta, err := buildPacketMeta(packet)
	if err != nil {
		t.Fatal(err)
	}
	ct := manager.getOrCreate(manager.epoch, meta, "app")
	ct.authStarted = true
	manager.completeAuth(manager.epoch, ct.authID, "connect-token", nil)
	oldConn := newTestL3Conn(manager)
	oldConn.writeFrameHook = func([]byte) error { return net.ErrClosed }
	tunnel.groups = map[string]*l3Group{"group": {conn: oldConn, manager: manager}}
	written := make(chan []byte, 1)
	tunnel.connect = func(_ context.Context, _ string, got *conntrackMgr) (*l3TunnelConn, error) {
		conn := newTestL3Conn(got)
		conn.writeFrameHook = func(frame []byte) error {
			written <- bytes.Clone(frame)
			return nil
		}
		return conn, nil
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

func TestReadLoopProcessesControlFramesWhenIncomingQueueIsFull(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	packet := makeUDPPacket(12345, 53)
	frameData := append([]byte{l3Version, cmdDataResp, byte(len(packet) >> 8), byte(len(packet))}, packet...)
	frameData = append(frameData, l3Version, cmdHeartbeatResp, 0x00, 0x00)
	conn := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		reader:       bufio.NewReader(bytes.NewReader(frameData)),
		incoming:     make(chan *buffer.View, 1),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	atomic.StoreInt32(&conn.heartbeatMisses, 2)
	queued := buffer.NewViewWithData([]byte("already queued"))
	defer queued.Release()
	conn.incoming <- queued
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
	if got := <-conn.incoming; got != queued {
		t.Fatal("full queue content changed")
	}
}

func TestIncomingAfterClose(t *testing.T) {
	conn := &l3TunnelConn{incoming: make(chan *buffer.View, 1), closeCh: make(chan struct{})}
	close(conn.closeCh)
	if conn.deliverIncoming(buffer.NewView(1)) || len(conn.incoming) != 0 {
		t.Fatal("accepted packet after close")
	}
}

func TestHeartbeatTimeoutClosesTunnelConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := newTestL3Conn(newConntrackMgr())
		transport := conn.tlsConn.NetConn().(*trackingNetConn)
		start := time.Now()
		probes := 0
		conn.writeFrameHook = func([]byte) error {
			probes++
			if elapsed := time.Since(start); elapsed != time.Duration(probes)*5*time.Second {
				t.Errorf("probe %d sent at %s, want 5s intervals", probes, elapsed)
			}
			return nil
		}
		go conn.heartbeatLoop()
		select {
		case <-transport.closed:
		case <-time.After((defaultHeartbeatMissLimit + 2) * 5 * time.Second):
			t.Fatal("heartbeat timeout did not close transport")
		}
		if isOpenL3Conn(conn) {
			t.Fatal("heartbeat timeout left the connection open")
		}
		if probes != defaultHeartbeatMissLimit || time.Since(start) != (defaultHeartbeatMissLimit+1)*5*time.Second {
			t.Fatalf("transport closed after %d probes at %s", probes, time.Since(start))
		}
	})
}

func TestPooledDataPayloadPreservesWireFormat(t *testing.T) {
	got := getDataPayload("x", []byte{1, 2, 3})
	want := []byte{l3Version, cmdDataReq, 0x01, 'x', 0x00, 0x00, 0x01, 0x00, 0x03, 0x01, 0x02, 0x03}
	if !bytes.Equal(got.payload, want) {
		t.Fatalf("pooled payload = % X, want % X", got.payload, want)
	}
	framePool.Put(got)

	next := getDataPayload("yz", []byte{4, 5})
	wantNext := []byte{l3Version, cmdDataReq, 0x02, 'y', 'z', 0x00, 0x00, 0x01, 0x00, 0x02, 0x04, 0x05}
	if !bytes.Equal(next.payload, wantNext) {
		t.Fatalf("reused payload = % X, want % X", next.payload, wantNext)
	}
	framePool.Put(next)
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

func TestReadFrameHandlesSplitAndCoalescedFrames(t *testing.T) {
	data := []byte{
		l3Version, cmdAuthResp, 0x84, 0x00, 0x02, 'o', 'k',
		l3Version, cmdHeartbeatResp, 0x00, 0x00,
	}
	conn := &l3TunnelConn{reader: bufio.NewReaderSize(iotest.OneByteReader(bytes.NewReader(data)), 2)}

	authFrame, err := conn.readFrame()
	if err != nil {
		t.Fatalf("readFrame(auth) error = %v", err)
	}
	defer authFrame.payload.Release()
	if authFrame.cmd != cmdAuthResp || authFrame.status != 0x84 || !bytes.Equal(authFrame.payload.AsSlice(), []byte("ok")) {
		t.Fatalf("auth frame = %#v", authFrame)
	}
	heartbeatFrame, err := conn.readFrame()
	if err != nil {
		t.Fatalf("readFrame(heartbeat) error = %v", err)
	}
	defer heartbeatFrame.payload.Release()
	if heartbeatFrame.cmd != cmdHeartbeatResp || heartbeatFrame.status != 0 || heartbeatFrame.payload.Size() != 0 {
		t.Fatalf("heartbeat frame = %#v", heartbeatFrame)
	}
}

func TestAuthTupleRejectsOutOfRangeProtocol(t *testing.T) {
	m := newConntrackMgr()
	key := packetMeta{srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{192, 0, 2, 2}, srcPort: 12345, dstPort: 443, proto: 6}
	ct := m.getOrCreate(m.epoch, key, "app")
	if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	m.nextAuthBatch(m.epoch, 1)
	for _, protocol := range []int{-250, 262} {
		ip := authIP{Atype: l3IPv4AddressType, Protocol: protocol, SrcAddr: "192.0.2.1", DestAddr: "192.0.2.2", SrcPort: 12345, DestPort: 443}
		if got := m.getByAuthResponseIP(ip); got != nil {
			t.Errorf("protocol %d matched flow %d", protocol, got.authID)
		}
	}
}

func TestReadFrameRejectsMissingPayload(t *testing.T) {
	for _, payload := range [][]byte{nil, {'o'}} {
		data := append([]byte{l3Version, cmdAuthResp, 0x84, 0, 2}, payload...)
		conn := &l3TunnelConn{reader: bufio.NewReader(bytes.NewReader(data))}
		if _, err := conn.readFrame(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("payload %q error = %v, want unexpected EOF", payload, err)
		}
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

func TestL3DataAcrossControlFrames(t *testing.T) {
	first := makeUDPPacket(12345, 53)
	second := make([]byte, 2000)
	second[0] = 0x45
	binary.BigEndian.PutUint16(second[2:], uint16(len(second)))
	var stream bytes.Buffer
	write := func(cmd byte, b []byte) {
		stream.Write([]byte{l3Version, cmd, byte(len(b) >> 8), byte(len(b))})
		stream.Write(b)
	}
	write(cmdDataResp, append(bytes.Clone(first), second[:2]...))
	write(cmdHeartbeatResp, nil)
	write(cmdDataResp, second[2:1000])
	write(cmdDataResp, second[1000:])
	write(cmdDataResp, append(bytes.Clone(first), 0x45, 0, 0, 1))
	write(cmdDataResp, first)
	c := newTestL3Conn(newConntrackMgr())
	c.incoming = make(chan *buffer.View, 4)
	c.reader = bufio.NewReader(iotest.OneByteReader(&stream))
	c.readLoop()
	if len(c.incoming) != 4 || c.dataStream != nil {
		t.Fatal("missing packets or retained partial frame")
	}
	for _, want := range [][]byte{first, second, first, first} {
		got := <-c.incoming
		defer got.Release()
		if !bytes.Equal(got.AsSlice(), want) {
			t.Fatal("corrupted packet")
		}
	}
}

func BenchmarkGetDataPayload(b *testing.B) {
	packet := make([]byte, 1400)
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	for i := 0; i < b.N; i++ {
		payload := getDataPayload("connect-token", packet)
		framePool.Put(payload)
	}
}

func TestL3ConnWritePreservesLengthAndResourceError(t *testing.T) {
	conn := newTestPlane(t, time.Hour).NewL3Conn(nil)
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
	packet := buffer.NewViewSize(1500)
	tunnel := newTestPlane(t, time.Hour)
	tunnel.dataChan <- packet
	got, err := tunnel.NewL3Conn(nil).ReadPacket()
	if err != nil || got != packet {
		t.Fatalf("unexpected packet or error: %v", err)
	}
	got.Release()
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
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		link := newTestPlane(t, time.Hour).NewL3Conn(func(_ netip.Addr, _ string, port int) (L3Route, bool) {
			if port == 53 {
				<-release
			}
			return L3Route{}, false
		})
		write := func(port uint16) {
			if _, err := link.Write(makeUDPPacket(12345, port)); !errors.Is(err, ErrResourceNotFound) {
				t.Errorf("port %d: %v", port, err)
			}
		}
		go write(53)
		synctest.Wait()
		write(80)
		close(release)
	})
}

func TestL3ReadUnblocksOnClose(t *testing.T) {
	for _, closePlane := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			plane := newTestPlane(t, time.Hour)
			link := plane.NewL3Conn(nil)
			done := make(chan error, 1)
			go func() { _, err := link.ReadPacket(); done <- err }()
			synctest.Wait()
			want := net.ErrClosed
			if closePlane {
				plane.Close()
				want = io.EOF
			} else {
				if err := link.Close(); err != nil {
					t.Fatal(err)
				}
				if err := link.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; !errors.Is(err, want) {
				t.Fatalf("ReadPacket()=%v, want %v", err, want)
			}
		})
	}
}

func TestEvictConnClosesRemovedTunnel(t *testing.T) {
	transport := &trackingNetConn{closed: make(chan struct{})}
	conn := &l3TunnelConn{
		tlsConn:      tls.Client(transport, &tls.Config{InsecureSkipVerify: true}),
		closeCh:      make(chan struct{}),
		conntrackMgr: newConntrackMgr(),
	}
	tunnel := newTestPlane(t, time.Hour)
	group := &l3Group{conn: conn, manager: conn.conntrackMgr}
	tunnel.groups["group"] = group
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { tunnel.retireConn("group", conn) })
	}
	wg.Wait()
	tunnel.connsMu.Lock()
	ok := group.conn == nil && group.connecting != nil && group.manager.epoch == 1
	tunnel.connsMu.Unlock()
	if !ok {
		t.Fatal("concurrent failures did not reserve exactly one replacement")
	}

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
					addr: addr, closeCh: make(chan struct{}),
					tlsConn:           tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
					sessionGeneration: control.snapshot().ticket.generation,
				}
			}
			old, candidate := makeConn("old.example:443"), makeConn("new.example:443")
			defer candidate.Close()
			done := make(chan struct{})
			tunnel := testDataPlane(control)
			tunnel.groups["group"] = &l3Group{conn: old, connecting: done}
			tunnel.vip = oldVIP
			defer tunnel.Close()
			candidate.initialVIP = newVIP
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
			if published := tunnel.publishConn("group", tunnel.groups["group"], candidate); published == failVIP {
				t.Fatalf("publication = %v with VIP failure = %v", published, failVIP)
			}
			if !failVIP {
				if !applied || !tunnel.vip.Equal(newVIP) || tunnel.groups["group"].conn != candidate || isOpenL3Conn(old) {
					t.Fatal("replacement did not apply VIP, publish candidate, and close incumbent")
				}
				if candidate.onVIP == nil || candidate.info.onSessionInvalid == nil {
					t.Fatal("published candidate lacks active callbacks")
				}
				return
			}
			if !tunnel.vip.Equal(oldVIP) || tunnel.groups["group"].conn != old || !isOpenL3Conn(old) {
				t.Fatal("failed candidate displaced the incumbent or its VIP")
			}
			if candidate.onVIP != nil || candidate.info.onSessionInvalid != nil {
				t.Fatal("failed candidate was activated")
			}
			select {
			case <-done:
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
	done := make(chan struct{})
	tunnel := &DataPlane{
		ctx: t.Context(), setup: TransportSetup{updates: control.updates},
		groups: map[string]*l3Group{"group": {connecting: done}},
	}
	candidate := &l3TunnelConn{addr: "candidate.example:443", sessionGeneration: control.snapshot().ticket.generation}
	control.setSessionSID("updated", nil)
	if tunnel.publishConn("group", tunnel.groups["group"], candidate) {
		t.Fatal("published candidate authenticated with a stale ticket")
	}
}

func TestNodeRefreshDiscardsInFlightOldConnection(t *testing.T) {
	client := newSessionTestClient()
	defer client.Close()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "old.example:443"}})
	initialVIP, oldVIP, newVIP := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2), net.IPv4(192, 0, 2, 3)
	tunnel := testDataPlane(client)
	tunnel.vip = initialVIP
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
			conntrackMgr: manager, closeCh: make(chan struct{}),
		}
	}
	oldConn := makeConn(nil)
	oldConn.initialVIP = oldVIP
	entered := make(chan struct{})
	release := make(chan struct{})
	tunnel.connect = func(_ context.Context, addr string, manager *conntrackMgr) (*l3TunnelConn, error) {
		if addr == "old.example:443" {
			close(entered)
			<-release
			return oldConn, nil
		}
		conn := makeConn(manager)
		conn.initialVIP = newVIP
		return conn, nil
	}
	result := make(chan *l3TunnelConn, 1)
	go func() {
		conn, err := tunnel.getConn("group")
		if err != nil {
			t.Errorf("getConn: %v", err)
		}
		result <- conn
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first connection attempt did not start")
	}
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "new.example:443"}})
	close(release)

	var current *l3TunnelConn
	select {
	case current = <-result:
		if current == nil || current == oldConn || current.addr != "new.example:443" {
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
	if oldConn.onVIP != nil || oldConn.info.onSessionInvalid != nil {
		t.Fatal("old transport was activated")
	}
	if len(applied) != 1 || !applied[0].Equal(newVIP) {
		t.Fatalf("applied VIPs = %v, want only %v", applied, newVIP)
	}
	updatedVIP := net.IPv4(192, 0, 2, 4)
	current.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.4"}`))
	if vip := tunnel.testVIP(); !vip.Equal(updatedVIP) {
		t.Fatalf("current node's VIP notification = %v, want %v", vip, updatedVIP)
	}
	tunnel.retireConn("group", current)
	current.handleSecondVipResp(0, []byte(`{"vip":"192.0.2.5"}`))
	if vip := tunnel.testVIP(); !vip.Equal(updatedVIP) {
		t.Fatalf("late VIP notification changed the address to %v", vip)
	}
}

func TestUnchangedBestNodeKeepsTunnelConnection(t *testing.T) {
	tunnel := newTestPlane(t, time.Millisecond)
	conn := newTestL3Conn(newConntrackMgr())
	conn.addr = "node:443"
	group := &l3Group{conn: conn, manager: conn.conntrackMgr}
	tunnel.groups = map[string]*l3Group{"group": group}
	tunnel.connect = func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
		t.Error("unchanged best node triggered a dial")
		return nil, net.ErrClosed
	}
	tunnel.prepareNodeChanges()
	tunnel.connsMu.Lock()
	defer tunnel.connsMu.Unlock()
	if group.conn != conn || group.connecting != nil || !isOpenL3Conn(conn) {
		t.Fatal("unchanged tunnel was closed or scheduled for replacement")
	}
}

func TestConntrackCapacityIsBounded(t *testing.T) {
	const maxEntries = 16384
	manager := newConntrackMgr()
	for i := 0; i < maxEntries+3616; i++ {
		manager.getOrCreate(manager.epoch, packetMeta{srcPort: uint16(i)}, "app")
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
	first := manager.getOrCreate(manager.epoch, testPacketKey("first"), "app")
	now = now.Add(30 * time.Second)
	second := manager.getOrCreate(manager.epoch, testPacketKey("second"), "app")
	now = now.Add(31 * time.Second)

	manager.removeExpired(nil)

	if manager.getByKey(first.key) != nil || manager.getByID(first.authID) != nil {
		t.Fatal("expired conntrack remained in an index")
	}
	if manager.getByKey(second.key) != second || manager.getByID(second.authID) != second {
		t.Fatal("active conntrack was removed")
	}
}

func TestPendingScanAfterFlowRemoval(t *testing.T) {
	m := newConntrackMgr()
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	var flows []*conntrack
	for i := range 5 {
		ct := m.getOrCreate(m.epoch, packetMeta{srcPort: uint16(i)}, "app")
		if err := m.cachePacket(m.epoch, ct, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		flows = append(flows, ct)
	}
	// Removing the first and middle entries moves live flows into their slots.
	flows[0].expiresAt = now
	flows[2].expiresAt = now
	jobs, more := m.nextAuthBatch(m.epoch, 5)
	if more || len(jobs) != 3 {
		t.Fatalf("jobs after expiry = %d, more=%t", len(jobs), more)
	}
	for _, i := range []int{3, 1, 4} {
		ct := flows[i]
		packets := m.completeAuth(m.epoch, ct.authID, "ok", nil)
		if len(packets) != 1 || !bytes.Equal(packets[0].data, []byte{byte(i)}) {
			t.Fatalf("flow %d lost its packet", i)
		}
	}
	if len(m.outstanding) != 0 || len(m.byID) != 0 || len(m.byKey) != 3 || m.pendingBytes.Load() != 0 {
		t.Fatal("pending dispatch, request and packet accounting diverged")
	}
	m.close()
}

func TestIdleAuthLoopSleepsAndResumes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConntrackMgr()
		scans, writes := 0, 0
		m.now = func() time.Time { scans++; return time.Now() }
		c := newTestL3Conn(m)
		c.authWake = make(chan struct{}, 1)
		c.writeFrameHook = func([]byte) error { writes++; return nil }
		go c.authLoop()
		defer c.Close()
		c.notifyAuth()
		synctest.Wait()
		for i := 1; i <= 2; i++ {
			time.Sleep(2 * defaultAuthScanInterval)
			synctest.Wait()
			before := scans
			time.Sleep(time.Minute)
			synctest.Wait()
			if scans != before {
				t.Fatal("idle tunnel kept scanning flows")
			}
			pkt := makeUDPPacket(uint16(1200+i), 53)
			key, err := buildPacketMeta(pkt)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.WritePacket(key, "app", pkt); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			time.Sleep(defaultAuthTimeout + defaultAuthScanInterval)
			synctest.Wait()
			if writes != 2*i {
				t.Fatalf("writes=%d, want initial request and retry for each flow", writes)
			}
			ct := m.getByKey(key)
			m.completeAuth(c.epoch, ct.authID, "done", nil)
		}
	})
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

	jobs, more := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
	if len(jobs) != 1 || more {
		t.Fatalf("auth batch = %d, more=%t, want 1, false", len(jobs), more)
	}
	if err := conn.sendAuthRequest(jobs[0]); err != nil {
		t.Fatalf("sendAuthRequest() error = %v", err)
	}
	manager.markAuthSent(manager.epoch, jobs[0].authID, time.Now().Add(defaultAuthTimeout))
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
	if !bytes.HasPrefix(frames[0], []byte{l3Version, cmdAuthReq}) {
		t.Fatalf("expected initial auth frame, got %x", frames[0])
	}
	for i, want := range [][]byte{wantFirst, second} {
		frame := frames[i+1]
		// A single data packet follows the token, reserved bytes, count and length.
		header := []byte{l3Version, cmdDataReq, 5, 't', 'o', 'k', 'e', 'n', 0, 0, 1}
		header = binary.BigEndian.AppendUint16(header, uint16(len(want)))
		if !bytes.Equal(frame, append(header, want...)) {
			t.Fatalf("flushed packet %d = %x, want cached copy %x", i, frame, want)
		}
	}
}

func TestBuildAuthRequestPreservesSignedJSONBytes(t *testing.T) {
	info := clientInfo{
		sidProvider: func() (sessionTicket, error) { return sessionTicket{sid: "sid\"\\\n\u2026"}, nil },
		deviceID:    "device\"\\<>&", connectionID: "connection\n",
	}
	meta := packetMeta{proto: 6, srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 2}, srcPort: 12345, dstPort: 443}
	ct := &conntrack{key: meta, appID: "app\"\\\n", authID: 42}
	key := []byte("signing-key")

	encoded, err := buildAuthRequest(info, key, ct)
	if err != nil {
		t.Fatal(err)
	}
	var signed authRequestIP
	if err := json.Unmarshal(encoded, &signed); err != nil {
		t.Fatal(err)
	}
	signature := signed.XRequestSig
	signed.XRequestSig = ""
	unsigned, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if signature != auth.Signature(key, unsigned) {
		t.Fatal("signature does not cover the canonical unsigned JSON")
	}
	signed.XRequestSig = signature
	want, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded request changed:\n got %s\nwant %s", encoded, want)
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
	last := -1
	for _, key := range wantKeys {
		position := bytes.Index(unsigned, []byte(`"`+key+`"`))
		if position < 0 {
			t.Fatalf("unsigned request missing %q: %s", key, unsigned)
		}
		if position <= last {
			t.Fatalf("unsigned request field order does not match binary struct: %s", unsigned)
		}
		last = position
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
		ct := manager.getOrCreate(manager.epoch, packetMeta{srcPort: uint16(i)}, "app")
		if err := manager.cachePacket(manager.epoch, ct, []byte{byte(i)}); err != nil {
			t.Fatalf("cachePacket(%d) error = %v", i, err)
		}
	}
	jobs, more := manager.nextAuthBatch(manager.epoch, 2)
	if len(jobs) != 2 || !more {
		t.Fatalf("first auth batch = %d, more=%t, want 2, true", len(jobs), more)
	}
	jobs, more = manager.nextAuthBatch(manager.epoch, 2)
	if len(jobs) != 1 || more {
		t.Fatalf("second auth batch = %d, more=%t, want 1, false", len(jobs), more)
	}
	jobs, more = manager.nextAuthBatch(manager.epoch, 2)
	if len(jobs) != 0 || more {
		t.Fatalf("duplicate auth batch = %d, more=%t, want 0, false", len(jobs), more)
	}
}

func TestAuthFailureClearsOnlyFailedConntrack(t *testing.T) {
	for _, status := range []byte{1, 0x83, 0x88} {
		t.Run(fmt.Sprintf("status_%02x", status), func(t *testing.T) {
			manager := newConntrackMgr()
			conn := &l3TunnelConn{closeCh: make(chan struct{}), conntrackMgr: manager}
			failed := manager.getOrCreate(manager.epoch, testPacketKey("failed"), "app")
			other := manager.getOrCreate(manager.epoch, testPacketKey("other"), "app")
			if err := manager.cachePacket(manager.epoch, failed, []byte{1}); err != nil {
				t.Fatal(err)
			}
			response, err := json.Marshal(authResponseIP{
				Code: 1, Message: "denied", Data: authResponseIPData{ConntrackHash: failed.authID},
			})
			if err != nil {
				t.Fatal(err)
			}
			manager.nextAuthBatch(manager.epoch, 1)
			conn.handleAuthResp(status, response)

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
		})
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
	ct := manager.getOrCreate(manager.epoch, meta, "app")
	if err := manager.cachePacket(manager.epoch, ct, nil); err != nil {
		t.Fatal(err)
	}
	manager.nextAuthBatch(manager.epoch, 1)
	response, err := json.Marshal(authResponseIP{Data: authResponseIPData{
		ConnectToken: "token",
		IP: authIP{
			Atype: l3IPv4AddressType, Protocol: int(meta.proto),
			SrcAddr: netip.AddrFrom4(meta.srcIP).String(), SrcPort: meta.srcPort,
			DestAddr: netip.AddrFrom4(meta.dstIP).String(), DestPort: meta.dstPort,
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	conn.handleAuthResp(0, response)

	token, authErr, authenticated := manager.authResult(manager.epoch, ct)
	if !authenticated || authErr != nil || token != "token" {
		t.Fatalf("auth result = token %q, err %v, authenticated %t", token, authErr, authenticated)
	}
}

func TestAuthResponseConnectToken(t *testing.T) {
	for _, tt := range []struct {
		name, token string
		code        int64
	}{
		{"empty", "", 0},
		{"preserves whitespace", " token ", 0},
		{"ignores business code", "token", 73600007},
	} {
		t.Run(tt.name, func(t *testing.T) {
			manager := newConntrackMgr()
			conn := newTestL3Conn(manager)
			var frames [][]byte
			conn.writeFrameHook = func(frame []byte) error {
				frames = append(frames, bytes.Clone(frame))
				return nil
			}
			ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
			if err := manager.cachePacket(manager.epoch, ct, makeUDPPacket(12345, 53)); err != nil {
				t.Fatal(err)
			}
			manager.nextAuthBatch(manager.epoch, 1)
			resp, err := json.Marshal(authResponseIP{Code: tt.code, Data: authResponseIPData{
				ConntrackHash: ct.authID, ConnectToken: tt.token,
			}})
			if err != nil {
				t.Fatal(err)
			}
			conn.handleAuthResp(0, resp)
			token, authErr, authenticated := manager.authResult(manager.epoch, ct)
			if !authenticated || authErr != nil || token != tt.token {
				t.Fatalf("auth result = token %q, err %v, authenticated %t", token, authErr, authenticated)
			}
			prefix := append([]byte{l3Version, cmdDataReq, byte(len(tt.token))}, tt.token...)
			if len(frames) != 1 || !bytes.HasPrefix(frames[0], prefix) {
				t.Fatalf("data frames = %x, want prefix %x", frames, prefix)
			}
		})
	}
}

func TestPendingPacketCacheMatchesBinaryLimitAndAuthTimeoutRetries(t *testing.T) {
	manager := newConntrackMgr()
	ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
	meta := ct.key
	packet := make([]byte, 300)
	for i := 0; i < defaultPendingPacketLimit; i++ {
		packet[0] = byte(i)
		if err := manager.cachePacket(manager.epoch, ct, packet); err != nil {
			t.Fatalf("cachePacket(%d) error = %v", i, err)
		}
	}
	if err := manager.cachePacket(manager.epoch, ct, []byte{0xff}); !errors.Is(err, errPendingPacketCacheFull) {
		t.Fatalf("cachePacket() error = %v, want cache full", err)
	}
	conn := &l3TunnelConn{conntrackMgr: manager}
	if err := conn.WritePacket(meta, "app", makeUDPPacket(12345, 53)); !errors.Is(err, errPendingPacketCacheFull) {
		t.Fatalf("WritePacket() = %v, want the cache-full status", err)
	}
	data := &DataPlane{ctx: t.Context(), groups: map[string]*l3Group{"group": {conn: conn}}}
	if err := data.writePacket(makeUDPPacket(12345, 53), meta, "app", "group"); err != nil {
		t.Fatalf("auth backpressure should not abort the link: %v", err)
	}
	if dropped := data.packetDrops.totals[l3DropAuthQueueFull].Load(); dropped != 1 {
		t.Fatalf("auth queue drop count = %d, want 1", dropped)
	}
	other := manager.getOrCreate(manager.epoch, testPacketKey("other"), "app")
	jobs, _ := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
	if len(jobs) != 1 {
		t.Fatalf("auth jobs = %d, want 1", len(jobs))
	}
	deadline := time.Unix(100, 0)
	for attempt := 1; attempt < defaultAuthMaxAttempts; attempt++ {
		manager.markAuthSent(manager.epoch, ct.authID, deadline)
		manager.expireAuth(manager.epoch, deadline, errL3TunnelAuthTimeout)
		if manager.getByKey(ct.key) != ct {
			t.Fatalf("attempt %d removed retryable conntrack", attempt)
		}
		jobs, _ = manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
		if len(jobs) != 1 || jobs[0] != ct {
			t.Fatalf("attempt %d retry jobs = %v, want conntrack", attempt, jobs)
		}
	}
	manager.markAuthSent(manager.epoch, ct.authID, deadline)
	manager.expireAuth(manager.epoch, deadline, errL3TunnelAuthTimeout)
	if manager.getByKey(ct.key) != nil {
		t.Fatal("timed out conntrack was not removed")
	}
	if manager.getByKey(other.key) != other {
		t.Fatal("auth timeout removed an unrelated conntrack")
	}
}

func TestAuthStatus84RetriesImmediately(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
	if err := manager.cachePacket(manager.epoch, ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	jobs, _ := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
	if len(jobs) != 1 {
		t.Fatalf("initial auth jobs = %d, want 1", len(jobs))
	}
	manager.markAuthSent(manager.epoch, ct.authID, now.Add(defaultAuthTimeout))
	conn := &l3TunnelConn{closeCh: make(chan struct{}), authWake: make(chan struct{}, 1), conntrackMgr: manager}
	response, err := json.Marshal(authResponseIP{
		Data: authResponseIPData{ConntrackHash: ct.authID},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.handleAuthResp(0x84, response)

	jobs, _ = manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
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
	ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
	if err := manager.cachePacket(manager.epoch, ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	manager.nextAuthBatch(manager.epoch, 1)
	// The gateway can respond while the write goroutine is still in Write.
	if !manager.retryAuth(manager.epoch, ct.authID, defaultAuthRetryWait) {
		t.Fatal("retry did not accept pending flow")
	}
	manager.markAuthSent(manager.epoch, ct.authID, now.Add(defaultAuthTimeout))
	now = now.Add(defaultAuthTimeout)
	manager.expireAuth(manager.epoch, now, errL3TunnelAuthTimeout)
	if batch, _ := manager.nextAuthBatch(manager.epoch, 1); len(batch) != 0 || ct.authTimeouts != 0 {
		t.Fatal("late write completion replaced gateway backoff with a timeout")
	}
}

func TestAuthRetryStatusesRecoverAfterRepeatedBusyResponses(t *testing.T) {
	for _, status := range []byte{0x85, 0x86, 0x87} {
		t.Run(fmt.Sprintf("status_%02x", status), func(t *testing.T) {
			now := time.Unix(1000, 0)
			manager := newConntrackMgr()
			manager.now = func() time.Time { return now }
			ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
			packet := makeUDPPacket(12345, 53)
			if err := manager.cachePacket(manager.epoch, ct, packet); err != nil {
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
				jobs, _ := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
				if len(jobs) != 1 || jobs[0] != ct {
					t.Fatalf("busy response %d auth jobs = %v, want conntrack", attempt, jobs)
				}
				manager.markAuthSent(manager.epoch, ct.authID, now.Add(defaultAuthTimeout))
				conn.handleAuthResp(status, response)
				now = now.Add(defaultAuthRetryWait - time.Nanosecond)
				if jobs, _ := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize); len(jobs) != 0 {
					t.Fatalf("busy response %d retried before 10s: %v", attempt, jobs)
				}
				now = now.Add(time.Nanosecond)
			}
			if ct.authTimeouts != 0 {
				t.Fatalf("busy responses consumed %d timeout attempts", ct.authTimeouts)
			}

			jobs, _ := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
			if len(jobs) != 1 || jobs[0] != ct {
				t.Fatalf("recovery auth jobs = %v, want conntrack", jobs)
			}
			manager.markAuthSent(manager.epoch, ct.authID, now.Add(defaultAuthTimeout))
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
	ct := manager.getOrCreate(manager.epoch, testPacketKey("flow"), "app")
	if err := manager.cachePacket(manager.epoch, ct, []byte{1}); err != nil {
		t.Fatal(err)
	}

	jobs, _ := manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
	manager.markAuthSent(manager.epoch, jobs[0].authID, now)
	manager.expireAuth(manager.epoch, now, errL3TunnelAuthTimeout)
	jobs, _ = manager.nextAuthBatch(manager.epoch, defaultAuthBatchSize)
	manager.markAuthSent(manager.epoch, jobs[0].authID, now.Add(defaultAuthTimeout))
	if !manager.retryAuth(manager.epoch, ct.authID, 0) {
		t.Fatal("server retry was rejected")
	}
	if ct.authTimeouts != 1 {
		t.Fatalf("auth timeouts after server retry = %d, want 1", ct.authTimeouts)
	}
}

func TestTCPConntrackUsesDirectionalStateTimeouts(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(manager.epoch, testPacketKey("tcp"), "app")

	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacketWithSeq(header.TCPFlagSyn, 100, 0), false)
	if got := ct.expiresAt.Sub(now); got != tcpOutboundSynTTL {
		t.Fatalf("SYN timeout = %s, want %s", got, tcpOutboundSynTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacketWithSeq(header.TCPFlagSyn|header.TCPFlagAck, 200, 101), true)
	if got := ct.expiresAt.Sub(now); got != tcpSynAckTTL {
		t.Fatalf("SYN-ACK timeout = %s, want %s", got, tcpSynAckTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacketWithSeq(header.TCPFlagAck, 101, 201), false)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("established timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), false)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("first FIN timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacket(header.TCPFlagAck), true)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("FIN ACK timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), true)
	if got := ct.expiresAt.Sub(now); got != tcpOutboundFirstClosedTTL {
		t.Fatalf("closed timeout = %s, want %s", got, tcpOutboundFirstClosedTTL)
	}
}

func TestTCPResetUsesCleanupTimeout(t *testing.T) {
	now := time.Unix(1000, 0)
	manager := newConntrackMgr()
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(manager.epoch, testPacketKey("tcp"), "app")
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacket(header.TCPFlagRst), true)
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
	ct := manager.getOrCreate(manager.epoch, testPacketKey("tcp"), "app")

	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacketWithSeq(header.TCPFlagSyn, 300, 0), true)
	if got := ct.expiresAt.Sub(now); got != tcpInboundSynTTL {
		t.Fatalf("inbound SYN timeout = %s, want %s", got, tcpInboundSynTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacketWithSeq(header.TCPFlagSyn|header.TCPFlagAck, 400, 301), false)
	if got := ct.expiresAt.Sub(now); got != tcpEstablishedTTL {
		t.Fatalf("inbound established timeout = %s, want %s", got, tcpEstablishedTTL)
	}
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), true)
	manager.trackPacket(manager.epoch, ct.key, ct.appID, makeTCPPacket(header.TCPFlagFin|header.TCPFlagAck), false)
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
	ct := manager.getOrCreate(manager.epoch, meta, "app")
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
		proto: uint8(header.TCPProtocolNumber),
		srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 1},
		srcPort: 12345, dstPort: 443,
	}
	tcpKey := meta
	meta.proto = uint8(header.UDPProtocolNumber)
	udpKey := meta
	if tcpKey == udpKey {
		t.Fatalf("TCP and UDP conntrack keys collided: %+v", tcpKey)
	}
}

func (t *DataPlane) testVIP() net.IP {
	t.vipMu.Lock()
	defer t.vipMu.Unlock()
	return bytes.Clone(t.vip)
}

func TestL3LinkSynchronizesCurrentAndFutureVIPs(t *testing.T) {
	current := net.IPv4(192, 0, 2, 2)
	next := net.IPv4(192, 0, 2, 3)
	tunnel := newTestPlane(t, time.Hour)
	tunnel.vip = current.To4()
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
	tunnel.updateVIPLocked(next)
	tunnel.vipMu.Unlock()
	if len(observed) != 2 || !observed[0].Equal(current) || !observed[1].Equal(next) {
		t.Fatalf("applied VIPs = %v, want %v and %v", observed, current, next)
	}
}

func TestUpdateVIPAppliesIPv4ToTunnelAndClient(t *testing.T) {
	oldIP := net.IPv4(192, 0, 2, 1)
	tunnel := &DataPlane{vip: oldIP.To4()}
	var applied net.IP
	calls := 0
	tunnel.applyVIP = func(ip net.IP) error {
		calls++
		applied = append(net.IP(nil), ip...)
		return nil
	}
	ipv4 := net.IPv4(198, 51, 100, 7)

	tunnel.vipMu.Lock()
	tunnel.updateVIPLocked(nil)
	tunnel.updateVIPLocked(net.ParseIP("2001:db8::1"))
	if !tunnel.vip.Equal(oldIP) || calls != 0 {
		t.Fatal("nil or IPv6-only update changed the IPv4 address")
	}
	tunnel.updateVIPLocked(ipv4)
	tunnel.vipMu.Unlock()
	ipv4[len(ipv4)-1] = 99

	got := tunnel.testVIP()
	want := net.IPv4(198, 51, 100, 7)
	if calls != 1 || !got.Equal(want) || !applied.Equal(want) {
		t.Fatalf("active VIP client=%s stack=%s, want %s", got, applied, want)
	}
}

func TestUpdateVIPKeepsOldAddressWhenStackRejectsUpdate(t *testing.T) {
	oldIP := net.IPv4(192, 0, 2, 1)
	tunnel := &DataPlane{vip: oldIP.To4(), applyVIP: func(net.IP) error { return errors.New("apply failed") }}

	tunnel.vipMu.Lock()
	tunnel.updateVIPLocked(net.IPv4(198, 51, 100, 7))
	tunnel.vipMu.Unlock()
	if got := tunnel.testVIP(); !got.Equal(oldIP) {
		t.Fatalf("rejected update changed client=%s", got)
	}
}

func TestExtractVIPUsesOnlyProtocolFields(t *testing.T) {
	tests := []struct {
		name, payload string
		want          net.IP
	}{
		{"data mixed", `{"code":0,"data":{"vip":"198.51.100.7","vip6":"2001:db8::7","gateway":"203.0.113.1"}}`, net.IPv4(198, 51, 100, 7)},
		{"top-level mixed", `{"vip":"198.51.100.7","vip6":"2001:db8::7","data":{"vip":"203.0.113.9"}}`, net.IPv4(198, 51, 100, 7)},
		{"IPv6-only", `{"vip6":"2001:db8::7"}`, nil},
		{"data IPv6-only", `{"data":{"vip6":"2001:db8::7"}}`, nil},
		{"top-level IPv6 suppresses data IPv4", `{"vip6":"2001:db8::7","data":{"vip":"198.51.100.7"}}`, nil},
		{"other fields ignored", `{"gateway":"203.0.113.1","data":{"gateway":"203.0.113.2"}}`, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractVIP([]byte(tt.payload))
			if (got == nil) != (tt.want == nil) || (got != nil && !got.Equal(tt.want)) {
				t.Fatalf("extractVIP() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSecondVIPNotificationUsesOnlyIPv4(t *testing.T) {
	for _, tt := range []struct {
		name, payload string
		want          net.IP
	}{
		{"IPv6-only", `{"vip6":"2001:db8::7"}`, nil},
		{"mixed", `{"vip":"198.51.100.7","vip6":"2001:db8::7"}`, net.IPv4(198, 51, 100, 7)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var updates []net.IP
			conn := &l3TunnelConn{onVIP: func(ip net.IP) { updates = append(updates, ip) }}
			conn.handleSecondVipResp(0, []byte(tt.payload))
			if tt.want == nil {
				if len(updates) != 0 {
					t.Fatalf("updates = %v, want no update", updates)
				}
				return
			}
			if len(updates) != 1 || !updates[0].Equal(tt.want) {
				t.Fatalf("updates = %v, want %v", updates, tt.want)
			}
		})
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
	tunnel := testDataPlane(client)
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
	firstFlow := first.getOrCreate(first.epoch, testPacketKey("first"), "app")
	secondFlow := second.getOrCreate(second.epoch, testPacketKey("second"), "app")
	if err := first.cachePacket(first.epoch, firstFlow, make([]byte, maxPendingBytes)); err != nil {
		t.Fatal(err)
	}
	if err := second.cachePacket(second.epoch, secondFlow, []byte{1}); !errors.Is(err, errPendingPacketCacheFull) {
		t.Fatalf("cache beyond shared budget: %v", err)
	}
	first.nextAuthBatch(first.epoch, 1)
	first.completeAuth(first.epoch, firstFlow.authID, "token", nil)
	if err := second.cachePacket(second.epoch, secondFlow, []byte{1}); err != nil {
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
		ct := manager.getOrCreate(manager.epoch, testPacketKey(key), "app")
		flows = append(flows, ct)
		if err := manager.cachePacket(manager.epoch, ct, []byte(key)); err != nil {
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
	replacement.epoch = manager.advanceEpoch()
	if !replacement.dispatchPendingAuth() || len(retried) != 3 || retried[0] != flows[0].authID || retried[1] != flows[1].authID || retried[2] != flows[2].authID {
		t.Fatalf("retried auth IDs %v", retried)
	}
	manager.completeAuth(manager.epoch, flows[0].authID, "token", nil)
	for range defaultAuthMaxAttempts {
		manager.expireAuth(manager.epoch, time.Now().Add(time.Hour), errL3TunnelAuthTimeout)
	}
	if manager.getByKey(flows[0].key) != flows[0] || manager.getByID(flows[0].authID) != nil {
		t.Fatal("completed flow must keep its route but leave the outstanding request index")
	}
}

func TestAuthTupleRequiresUniqueProtocolMatch(t *testing.T) {
	manager := newConntrackMgr()
	meta := packetMeta{srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{192, 0, 2, 2}, srcPort: 12345, dstPort: 443}
	var tcp, udp *conntrack
	for _, proto := range []uint8{6, 17} {
		meta.proto = proto
		flow := manager.getOrCreate(manager.epoch, meta, "app")
		if err := manager.cachePacket(manager.epoch, flow, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if proto == 6 {
			tcp = flow
		} else {
			udp = flow
		}
	}
	manager.nextAuthBatch(manager.epoch, 2)
	tuple := authIP{Atype: l3IPv4AddressType, SrcAddr: netip.AddrFrom4(meta.srcIP).String(), DestAddr: netip.AddrFrom4(meta.dstIP).String(), SrcPort: meta.srcPort, DestPort: meta.dstPort}
	conn := &l3TunnelConn{conntrackMgr: manager, writeFrameHook: func([]byte) error { return nil }}
	respond := func(id uint64) {
		t.Helper()
		response, err := json.Marshal(authResponseIP{Data: authResponseIPData{IP: tuple, ConntrackHash: id, ConnectToken: "token"}})
		if err != nil {
			t.Fatal(err)
		}
		conn.handleAuthResp(0, response)
	}
	respond(0)
	if tcp.authWork == nil || udp.authWork == nil {
		t.Fatal("ambiguous response authenticated a flow")
	}
	tuple.Protocol = 6
	respond(tcp.authID + 100)
	if tcp.authWork == nil || udp.authWork == nil {
		t.Fatal("an unknown request ID fell back to the matching tuple")
	}
	respond(0)
	if tcp.authWork != nil || tcp.authErr != nil || tcp.connectToken != "token" || udp.authWork == nil {
		t.Fatal("a unique TCP tuple did not authenticate its flow")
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
	tunnel := &DataPlane{ctx: t.Context(), groups: map[string]*l3Group{"campus": {conn: conn}}}
	link := tunnel.NewL3Conn(func(_ netip.Addr, protocol string, port int) (L3Route, bool) {
		return L3Route{AppID: "dns", NodeGroupID: "campus"}, protocol == "udp" && port == 53
	})
	if err := link.processIPV4(first); err != nil {
		t.Fatal(err)
	}
	// Simulate the outbound stack releasing and reusing the first packet.
	clear(first)
	route, ok := link.fragmentFor(last, false)
	if !ok || route.meta.srcIP != [4]byte(last.SourceAddressSlice()) ||
		route.meta.dstIP != [4]byte(last.DestinationAddressSlice()) {
		t.Fatal("retained fragment metadata borrowed the first packet")
	}
	if err := link.processIPV4(last); err != nil {
		t.Fatal(err)
	}
	jobs, _ := manager.nextAuthBatch(manager.epoch, 10)
	if len(jobs) != 1 || jobs[0].appID != "dns" || len(jobs[0].pending) != 2 || !bytes.Equal(jobs[0].pending[1].data, last) {
		t.Fatalf("fragments were not queued together on the selected flow: %v", jobs)
	}
	if _, err := buildPacketMeta(last); err == nil {
		t.Fatal("tail fragment provided transport metadata")
	}
	conn.refreshIncomingConntrack(last)
	if len(link.fragments) != 0 {
		t.Fatal("completed datagram retained a fragment route")
	}
}

func TestReconnectForegroundBoundAndHealthyGroup(t *testing.T) {
	client := newSessionTestClient()
	client.publishNodes(nodeSnapshot{addresses: map[string]string{"offline": "offline:443"}})
	healthy := &l3TunnelConn{closeCh: make(chan struct{}), tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}), conntrackMgr: newConntrackMgr()}
	tunnel := testDataPlane(client)
	tunnel.groups["healthy"] = &l3Group{conn: healthy}
	tunnel.reconnectInterval = time.Millisecond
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
	if got := tunnel.Stats().UnavailableGroups; got != 1 {
		t.Fatalf("unavailable groups = %d, want 1", got)
	}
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
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			manager := newConntrackMgr()
			now := time.Now()
			manager.now = func() time.Time { return now }
			for i := range size {
				manager.getOrCreate(manager.epoch, packetMeta{srcPort: uint16(i)}, "app")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				manager.getOrCreate(manager.epoch, packetMeta{}, "app")
			}
		})
	}
}

func (m *conntrackMgr) getByKey(key packetMeta) *conntrack {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.byKey[key]
}

func TestPendingPacketsAcrossReconnect(t *testing.T) {
	for _, tt := range []struct {
		name                string
		reconnect, response time.Duration
		wantFrames          int
	}{
		{"short outage", 10 * time.Second, 11 * time.Second, 2},
		{"expired before retry", time.Hour, time.Hour, 0},
		{"expired during retry", 119 * time.Second, udpConntrackTTL, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Unix(1000, 0)
			now := start
			m := newConntrackMgr()
			m.now = func() time.Time { return now }
			packet := makeUDPPacket(12345, 53)
			key, err := buildPacketMeta(packet)
			if err != nil {
				t.Fatal(err)
			}
			first := &l3TunnelConn{conntrackMgr: m}
			if err := first.WritePacket(key, "app", packet); err != nil {
				t.Fatal(err)
			}
			jobs, _ := m.nextAuthBatch(m.epoch, defaultAuthBatchSize)
			id := jobs[0].authID
			m.markAuthSent(m.epoch, id, now.Add(defaultAuthTimeout))
			now = start.Add(tt.reconnect)
			var frames [][]byte
			next := &l3TunnelConn{conntrackMgr: m, info: clientInfo{sidProvider: testSID}, writeFrameHook: func(data []byte) error {
				frames = append(frames, bytes.Clone(data))
				return nil
			}}
			m.expireAuth(m.epoch, now, errL3TunnelAuthTimeout)
			next.dispatchPendingAuth()
			now = start.Add(tt.response)
			next.completeAuthentication(id, "token", nil)
			if len(frames) != tt.wantFrames || (len(frames) == 2 && !bytes.HasSuffix(frames[1], packet)) {
				t.Fatalf("got %d frames, want %d with valid payload", len(frames), tt.wantFrames)
			}
			if m.pendingBytes.Load() != 0 || (tt.wantFrames < 2 && m.getByID(id) != nil) {
				t.Fatal("pending bytes or expired flow retained")
			}
		})
	}
}

func TestRetiredAuthCannotConsumeReplacementQueue(t *testing.T) {
	for _, tc := range []struct {
		name, addr string
		refresh    bool
	}{
		{"same node", "a:443", false},
		{"different node", "b:443", false},
		{"SID refresh during switch", "b:443", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control := newSessionTestClient()
			defer control.Close()
			m := newConntrackMgr()
			g := &l3Group{manager: m}
			plane := testDataPlane(control)
			plane.groups["g"] = g
			defer plane.Close()
			var data [][]byte
			publish := func(addr string) *l3TunnelConn {
				control.publishNodes(nodeSnapshot{addresses: map[string]string{"g": addr}})
				c := &l3TunnelConn{
					addr: addr, conntrackMgr: m, closeCh: make(chan struct{}),
					tlsConn:           tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
					sessionGeneration: control.snapshot().ticket.generation,
					info:              clientInfo{sidProvider: control.snapshot().sessionSID},
					writeFrameHook: func(frame []byte) error {
						if frame[1] == cmdDataReq {
							data = append(data, bytes.Clone(frame))
						}
						return nil
					},
				}
				g.connecting = make(chan struct{})
				if !plane.publishConn("g", g, c) {
					t.Fatal("publication failed")
				}
				return c
			}
			packet := makeUDPPacket(12345, 53)
			key, err := buildPacketMeta(packet)
			if err != nil {
				t.Fatal(err)
			}
			old := publish("a:443")
			if err := old.WritePacket(key, "app", packet); err != nil || !old.dispatchPendingAuth() {
				t.Fatalf("initial auth: %v", err)
			}
			ct := m.getByKey(key)
			if tc.refresh {
				control.setSessionSID("new", nil)
			}
			next := publish(tc.addr)
			if ct.authStarted || !ct.authDeadline.IsZero() {
				t.Fatal("old request still owns queued packets")
			}
			if err := next.WritePacket(key, "app", packet); err != nil || !next.dispatchPendingAuth() {
				t.Fatalf("replacement auth: %v", err)
			}
			deadline := ct.authDeadline
			if !ct.authStarted || deadline.IsZero() {
				t.Fatal("replacement did not take over")
			}
			m.markAuthSent(old.epoch, ct.authID, deadline.Add(-time.Hour))
			m.expireAuth(old.epoch, deadline, errL3TunnelAuthTimeout)
			for _, id := range []uint64{ct.authID, 0} {
				resp, err := json.Marshal(authResponseIP{Data: authResponseIPData{ConntrackHash: id, ConnectToken: "old", IP: authIP{
					Atype: l3IPv4AddressType, Protocol: int(key.proto), SrcAddr: netip.AddrFrom4(key.srcIP).String(), SrcPort: key.srcPort,
					DestAddr: netip.AddrFrom4(key.dstIP).String(), DestPort: key.dstPort,
				}}})
				if err != nil {
					t.Fatal(err)
				}
				for _, status := range []byte{authImmediateRetryStatus, authRetryStatusMin, 1, 0} {
					old.handleAuthResp(status, resp)
					if ct.authWork == nil || !ct.authStarted || ct.authTimeouts != 0 || ct.authDeadline != deadline || ct.connectToken != "" || m.pendingBytes.Load() != int64(2*len(packet)) || len(data) > 0 {
						t.Fatalf("retired response status %x id %d changed replacement queue", status, id)
					}
				}
			}
			old.handleAuthResp(1, []byte(`{"code":75500002}`))
			if plane.ctx.Err() != nil || control.Context().Err() != nil {
				t.Fatal("retired rejection canceled session")
			}
			next.completeAuthentication(ct.authID, "new", nil)
			if len(data) != 2 || ct.connectToken != "new" || m.pendingBytes.Load() != 0 {
				t.Fatal("replacement did not flush both packets")
			}
			next.handleAuthResp(1, []byte(`{"code":75500002}`))
			if !errors.Is(context.Cause(plane.ctx), auth.ErrSessionInvalid) || control.Context().Err() != nil {
				t.Fatal("current rejection must terminate only the data plane")
			}
		})
	}
}

func TestRepeatedAuthRetryExpiresOnlyOldPackets(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newConntrackMgr()
	m.now = func() time.Time { return now }
	m.drops = new(l3PacketDropCounters)
	var data [][]byte
	c := &l3TunnelConn{conntrackMgr: m, writeFrameHook: func(frame []byte) error { data = append(data, bytes.Clone(frame)); return nil }}
	key := testPacketKey("udp")
	for second := 0; second <= 180; second++ {
		if second%60 == 0 && second < 180 {
			if err := c.WritePacket(key, "app", makeUDPPacket(12345, uint16(second+53))); err != nil {
				t.Fatal(err)
			}
		}
		ct := m.getByKey(key)
		if second == 180 {
			jobs, _ := m.nextAuthBatch(c.epoch, 1)
			if len(jobs) != 1 || m.pendingBytes.Load() != int64(len(makeUDPPacket(12345, 53))) || ct.authTimeouts != 0 || m.drops.totals[l3DropAuthExpired].Load() != 2 {
				t.Fatal("wrong age, retry budget or queued byte count")
			}
			c.completeAuthentication(ct.authID, "new", nil)
			if len(data) != 1 || !bytes.HasSuffix(data[0], makeUDPPacket(12345, 173)) || m.pendingBytes.Load() != 0 {
				t.Fatal("expected only the most recent packet")
			}
			break
		}
		if jobs, _ := m.nextAuthBatch(c.epoch, 1); len(jobs) != 1 {
			t.Fatalf("no job at %ds", second)
		}
		m.markAuthSent(c.epoch, ct.authID, now.Add(defaultAuthTimeout))
		c.scheduleAuthRetry(ct.authID, 0)
		if second == 0 {
			if jobs, _ := m.nextAuthBatch(c.epoch, 1); len(jobs) != 1 {
				t.Fatal("first 0x84 must retry immediately")
			}
			c.scheduleAuthRetry(ct.authID, 0)
		}
		if jobs, _ := m.nextAuthBatch(c.epoch, 1); len(jobs) != 0 {
			t.Fatal("busy loop after repeated 0x84")
		}
		now = now.Add(time.Second)
	}
}

func TestDataPlaneCloseJoinsDialAndWatcher(t *testing.T) {
	control := newSessionTestClient()
	defer control.Close()
	control.publishNodes(nodeSnapshot{addresses: map[string]string{"g": "a:443"}})
	for i := 0; i < 20; i++ {
		plane := NewDataPlane(t.Context(), &TransportSetup{gateway: control.snapshot()})
		start, done := make(chan struct{}), make(chan struct{})
		plane.connect = func(ctx context.Context, _ string, _ *conntrackMgr) (*l3TunnelConn, error) {
			close(start)
			<-ctx.Done()
			defer close(done)
			return nil, ctx.Err()
		}
		go plane.getConn("g")
		<-start
		plane.Close()
		select {
		case <-done:
		default:
			t.Fatal("Close returned with a live dialer")
		}
		if _, err := plane.getConn("g"); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("admitted dial after close: %v", err)
		}
	}
}

func TestCanceledPlaneRejectsPacketsBeforeVIPCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	plane := NewDataPlane(ctx, &TransportSetup{})
	defer plane.Close()
	link := plane.NewL3Conn(nil)
	// VIP application can still hold the publication lock when the session ends.
	plane.vipMu.Lock()
	defer plane.vipMu.Unlock()
	cancel()
	if n, err := link.Write(makeUDPPacket(12345, 53)); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after cancellation = %d, %v", n, err)
	}
}

func BenchmarkL3ReceiveBatch(b *testing.B) {
	for _, count := range []int{1, 2, 8} {
		b.Run(strconv.Itoa(count), func(b *testing.B) {
			packet := makeUDPPacket(12345, 53)
			if count <= 2 {
				packet = append(packet, make([]byte, 1400-len(packet))...)
				binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
			}
			wire := []byte{l3Version, cmdDataResp}
			wire = binary.BigEndian.AppendUint16(wire, uint16(len(packet)*count))
			wire = append(wire, bytes.Repeat(packet, count)...)
			source := bytes.NewReader(wire)
			c := l3TunnelConn{reader: bufio.NewReader(source), incoming: make(chan *buffer.View, count), conntrackMgr: newConntrackMgr()}
			b.ReportAllocs()
			for b.Loop() {
				source.Reset(wire)
				fr, err := c.readFrame()
				if err != nil || !c.receiveData(fr.payload) || len(c.incoming) != count {
					b.Fatal("missing frame", err)
				}
				for range count {
					(<-c.incoming).Release()
				}
			}
		})
	}
}

func TestL3SplitFrameOwnership(t *testing.T) {
	first, second := makeUDPPacket(12345, 53), makeUDPPacket(23456, 443)
	for _, size := range []int{128, 65535} {
		wire := buffer.NewView(size)
		wire.Write(first)
		wire.Write(second)
		data := wire.AsSlice()
		c := l3TunnelConn{incoming: make(chan *buffer.View, 2), conntrackMgr: newConntrackMgr()}
		if !c.receiveData(wire) || len(c.incoming) != 2 {
			t.Fatal("missing packets")
		}
		a, b := <-c.incoming, <-c.incoming
		defer b.Release()
		sharedA := &a.AsSlice()[0] == &data[0]
		sharedB := &b.AsSlice()[0] == &data[len(first)]
		a.Release()
		if sharedA != (size == 128) || sharedB != sharedA || !bytes.Equal(b.AsSlice(), second) {
			t.Fatal("unexpected storage sharing or corrupted packet")
		}
	}
}

func TestL3PartialFramesBoundStorage(t *testing.T) {
	const size = 1400
	packet := make([]byte, size)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], size)
	var wire bytes.Buffer
	write := func(data []byte) {
		wire.Write([]byte{l3Version, cmdDataResp, byte(len(data) >> 8), byte(len(data))})
		wire.Write(data)
	}
	write(packet[:size/2])
	for range 64 {
		write(append(bytes.Clone(packet[size/2:]), packet[:size/2]...))
	}
	c := l3TunnelConn{reader: bufio.NewReader(&wire), incoming: make(chan *buffer.View, 1), conntrackMgr: newConntrackMgr()}
	defer func() {
		if c.dataStream != nil {
			c.dataStream.Release()
		}
	}()
	for i := range 65 {
		fr, err := c.readFrame()
		if err != nil || !c.receiveData(fr.payload) {
			t.Fatal("read frame", err)
		}
		if i != 0 {
			if len(c.incoming) != 1 {
				t.Fatal("missing packet")
			}
			got := <-c.incoming
			ok := bytes.Equal(got.AsSlice(), packet)
			got.Release()
			if !ok {
				t.Fatal("corrupt packet")
			}
		}
		if c.dataStream.Size() != size/2 || c.dataStream.Capacity() > 4096 {
			t.Fatalf("frame %d retained %d bytes in %d bytes", i, c.dataStream.Size(), c.dataStream.Capacity())
		}
	}
}

// One pending flow amid established traffic. Exercise the same timeout
// and dispatch passes as an active tunnel without involving network I/O.
func BenchmarkL3PendingScan(b *testing.B) {
	for _, size := range []int{1, 128, 8192} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			m := newConntrackMgr()
			now := time.Unix(1000, 0)
			m.now = func() time.Time { return now }
			for i := range size {
				ct := m.getOrCreate(m.epoch, packetMeta{srcPort: uint16(i)}, "app")
				if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
					b.Fatal(err)
				}
				ct.authStarted = true
				m.completeAuth(m.epoch, ct.authID, "ok", nil)
			}
			ct := m.getOrCreate(m.epoch, packetMeta{srcPort: 65535}, "app")
			if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
				b.Fatal(err)
			}
			m.nextAuthBatch(m.epoch, defaultAuthBatchSize)
			m.markAuthSent(m.epoch, ct.authID, now.Add(time.Second))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if !m.expireAuth(m.epoch, now, errL3TunnelAuthTimeout) {
					b.Fatal("lost pending flow")
				}
				m.nextAuthBatch(m.epoch, defaultAuthBatchSize)
			}
		})
	}
}

func TestCompletedFlowRejectsWritesAfterEviction(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(fmt.Sprintf("replacement=%t", replacement), func(t *testing.T) {
			now := time.Unix(1000, 0)
			m := newConntrackMgr()
			m.now = func() time.Time { return now }
			key := testPacketKey("flow")
			ct := m.getOrCreate(m.epoch, key, "app")
			if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
				t.Fatal(err)
			}
			m.nextAuthBatch(m.epoch, 1)
			m.completeAuth(m.epoch, ct.authID, "old-token", nil)
			if replacement {
				m.getOrCreate(m.epoch, key, "new-app")
			} else {
				now = now.Add(defaultConntrackTTL)
				m.removeExpired(nil)
			}
			// A writer can retain ct while waiting for the per-flow send lock.
			if _, err, done := m.authResult(m.epoch, ct); !done || !errors.Is(err, errConntrackEvicted) {
				t.Fatalf("evicted auth result = %v, %t", err, done)
			}
			if err := m.cachePacket(m.epoch, ct, []byte{2}); !errors.Is(err, errConntrackEvicted) {
				t.Fatalf("cache on evicted flow = %v", err)
			}
		})
	}
}

func BenchmarkBuildAuthRequest(b *testing.B) {
	manager := newConntrackMgr()
	now := time.Unix(1000, 0)
	manager.now = func() time.Time { return now }
	ct := manager.getOrCreate(manager.epoch, packetMeta{srcIP: [4]byte{10, 0, 0, 2}, dstIP: [4]byte{192, 0, 2, 10}, srcPort: 12345, dstPort: 8080, proto: 6}, "portal")
	info := clientInfo{
		sidProvider: testSID,
		deviceID:    "00112233445566778899aabbccddeeff", connectionID: "connection",
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := buildAuthRequest(info, key, ct); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGetConnActiveParallel(b *testing.B) {
	tunnel := &DataPlane{ctx: context.Background(), groups: map[string]*l3Group{
		"group": {conn: &l3TunnelConn{closeCh: make(chan struct{})}},
	}}
	tunnel.publishActiveLocked()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if conn, err := tunnel.getConn("group"); err != nil || conn == nil {
				b.Fatalf("getConn() = %v, %v", conn, err)
			}
		}
	})
}

func BenchmarkGetConnActive(b *testing.B) {
	tunnel := &DataPlane{ctx: context.Background(), groups: map[string]*l3Group{
		"group": {conn: &l3TunnelConn{closeCh: make(chan struct{})}},
	}}
	tunnel.publishActiveLocked()
	b.ReportAllocs()
	for b.Loop() {
		if conn, err := tunnel.getConn("group"); err != nil || conn == nil {
			b.Fatalf("getConn() = %v, %v", conn, err)
		}
	}
}

func TestAuthBackoffSurvivesReplacementAndStopsWhenEmpty(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newConntrackMgr()
	m.now = func() time.Time { return now }
	ct := m.getOrCreate(m.epoch, testPacketKey("flow"), "app")
	if err := m.cachePacket(m.epoch, ct, []byte{1}); err != nil {
		t.Fatal(err)
	}
	m.nextAuthBatch(m.epoch, 1)
	if !m.retryAuth(m.epoch, ct.authID, time.Second) {
		t.Fatal("busy reply ignored")
	}
	epoch := m.advanceEpoch()
	if jobs, _ := m.nextAuthBatch(epoch, 1); len(jobs) != 0 {
		t.Fatal("replacement bypassed gateway backoff")
	}
	now = now.Add(time.Second)
	m.expireAuth(epoch, now, errL3TunnelAuthTimeout)
	if jobs, _ := m.nextAuthBatch(epoch, 1); len(jobs) != 1 || ct.authTimeouts != 0 {
		t.Fatal("backoff counted as timeout")
	}
	// A retry was selected, but its write has not completed yet.
	now = now.Add(defaultAuthTimeout)
	if !m.expireAuth(epoch, now, errL3TunnelAuthTimeout) || ct.authTimeouts != 0 {
		t.Fatal("retry inherited the expired backoff as its response deadline")
	}
	if !m.retryAuth(epoch, ct.authID, time.Second) {
		t.Fatal("retry ignored")
	}
	now = now.Add(maxPendingAge)
	ct.expiresAt = now.Add(time.Hour)
	m.removeExpired(nil)
	if m.expireAuth(epoch, now, errL3TunnelAuthTimeout) {
		t.Fatal("empty queue kept retry scan alive")
	}
}
