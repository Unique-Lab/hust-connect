// SPDX-License-Identifier: AGPL-3.0-only

package gvisor

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type testFlow struct {
	proto uint8
	port  uint16
	dst   netip.AddrPort
}

type testRoutedLink struct {
	net.Conn
	routes sync.Map
	sent   chan string
}

func (l *testRoutedLink) BindRoute(proto uint8, port uint16, dst netip.AddrPort, route policy.Route) func() {
	key := testFlow{proto, port, dst}
	l.routes.Store(key, route)
	return func() { l.routes.Delete(key) }
}

func (l *testRoutedLink) Write(packet []byte) (int, error) {
	offset := int(packet[0]&15) * 4
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(packet[16:20])), binary.BigEndian.Uint16(packet[offset+2:]))
	key := testFlow{packet[9], binary.BigEndian.Uint16(packet[offset:]), dst}
	app := "missing"
	if value, ok := l.routes.Load(key); ok {
		app = value.(policy.Route).AppID
	}
	select {
	case l.sent <- app:
	default:
	}
	return len(packet), nil
}

func TestGVisorBindsEachRouteBeforeFirstPacket(t *testing.T) {
	reader, writer := net.Pipe()
	defer writer.Close()
	link := &testRoutedLink{Conn: reader, sent: make(chan string, 8)}
	stack, err := NewStack(pipeClient{conn: link})
	if err != nil {
		t.Fatal(err)
	}
	defer stack.Close()
	receive := func(want string) {
		t.Helper()
		select {
		case app := <-link.sent:
			if app != want {
				t.Fatalf("packet routed as %q, want %q", app, want)
			}
		case <-time.After(time.Second):
			t.Fatal("no packet")
		}
	}
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 88), Port: 443}
	var sockets []net.Conn
	for _, app := range []string{"alpha", "beta"} {
		conn, err := stack.DialUDP(context.Background(), addr, policy.Route{AppID: app})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = conn.Write([]byte(app)); err != nil {
			t.Fatal(err)
		}
		receive(app)
		sockets = append(sockets, conn)
	}
	if sockets[0].LocalAddr().String() == sockets[1].LocalAddr().String() {
		t.Fatal("flows share source port")
	}
	for _, c := range sockets {
		_ = c.Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := stack.DialTCP(ctx, &net.TCPAddr{IP: addr.IP, Port: addr.Port}, policy.Route{AppID: "tcp", EnableTCPPrefL3: true})
		done <- err
	}()
	receive("tcp")
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dial error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("dial did not stop")
	}
	link.routes.Range(func(key, value any) bool { t.Errorf("binding survived closed socket: %v", key); return true })
}
