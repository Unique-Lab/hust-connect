// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestRunTUNPacketFlows(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	events := make(chan string, 256)
	log.SetRouteDebugSink(func(line string) {
		select {
		case events <- line:
		default:
		}
	})
	t.Cleanup(func() { log.SetRouteDebugSink(nil) })

	hostIP := netip.MustParseAddr("198.51.100.8")
	campusIP := netip.MustParseAddr("192.0.2.20")
	publicCampusIP := netip.MustParseAddr("210.42.108.232")
	privateCampusIP := netip.MustParseAddr("10.42.108.232")
	campusDNS := netip.MustParseAddr("202.114.0.131")
	dnsIP := netip.MustParseAddr("192.0.2.53")
	fallback := []netip.Addr{netip.MustParseAddr("192.0.2.54"), netip.MustParseAddr("192.0.2.55")}
	prefix := netip.MustParsePrefix("198.18.0.0/24")
	const port = 8443
	const httpsPort = 443

	vpn := tunTestVPN{t: t, campusIP: campusIP, hostIP: hostIP}
	direct := func(_ context.Context, network, address string) (net.Conn, error) {
		switch {
		case network == "tcp4" && address == netip.AddrPortFrom(fallback[1], 53).String():
			return testDNSAnswers(publicCampusIP), nil
		case network == "udp4" && address == netip.AddrPortFrom(fallback[0], 53).String():
			return testPeer(func(conn net.Conn) []byte {
				var buf [512]byte
				n, err := conn.Read(buf[:])
				if err != nil || n < 12 {
					return nil
				}
				// Preserve the complete wire query in a response with no answers.
				buf[2] |= 0x80
				return buf[:n]
			}), nil
		case network == "tcp4" && address == netip.AddrPortFrom(fallback[0], httpsPort).String(),
			network == "udp4" && address == netip.AddrPortFrom(hostIP, port).String(),
			network == "tcp4" && address == netip.AddrPortFrom(hostIP, httpsPort).String(),
			network == "tcp4" && address == netip.AddrPortFrom(publicCampusIP, httpsPort).String():
		default:
			t.Errorf("unexpected direct %s dial to %s", network, address)
			return nil, errors.New("unexpected direct dial")
		}
		return tunTestEcho("direct"), nil
	}
	publicDNS := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return testDNSAnswers(hostIP), nil
	}}
	router := newRouterWithUnderlay(vpn, nil, DomainResources{
		"private.example": {{policyRule: policyRule{Protocol: "tcp", PortMin: port, PortMax: port, AppID: "private"}, Addresses: []netip.Addr{hostIP}}},
	}, buildIPIndex(IPIndex{
		testIPRange(campusDNS, campusDNS, policyRule{PortMin: 53, PortMax: 53, Protocol: "udp", AppID: "campus-dns"}),
		testIPRange(publicCampusIP, publicCampusIP, policyRule{PortMin: httpsPort, PortMax: httpsPort, Protocol: "tcp", AppID: "denied-tcp"}),
		testIPRange(privateCampusIP, privateCampusIP, policyRule{PortMin: httpsPort, PortMax: httpsPort, Protocol: "tcp", AppID: "denied-tcp"}),
	}), direct, publicDNS)
	defer router.Close()
	session, disconnect := context.WithCancelCause(ctx)
	defer disconnect(nil)
	connection := &Connection{lifecycle: session, data: dataSession{router: router, tunReady: true}}

	device, os := net.Pipe()
	defer os.Close()
	result := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		result <- connection.RunTUN(ctx, tunTestDevice{device}, TUNOptions{DNS: dnsIP, FallbackDNS: fallback, DomainPrefix: prefix}, func() {
			close(ready)
		})
	}()
	select {
	case <-ready:
	case err := <-result:
		t.Fatalf("TUN failed before ready: %v", err)
	case <-ctx.Done():
		t.Fatal("TUN never became ready")
	}
	halfOpen := make(chan struct{})
	app := tunTestNetwork(t, ctx, os, halfOpen)

	var fake netip.Addr
	for _, tc := range []struct {
		server netip.Addr
		host   string
		want   netip.Addr
		tcp    bool
	}{
		{dnsIP, "private.example.", prefix.Addr().Next(), false},
		{fallback[0], "gcxl.hust.edu.cn.", campusIP, false},
		{fallback[1], "bar.tjmu.edu.cn.", campusIP, true},
		{dnsIP, "service.hust.edu.cn.", campusIP, false},
		{dnsIP, "public.example.", hostIP, true},
		{fallback[1], "fakehust.edu.cn.", publicCampusIP, true},
	} {
		conn := tunTestDial(t, ctx, app, tc.tcp, tc.server, 53)
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(tc.host), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}}}
		packet, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if tc.tcp {
			packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
		}
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		var response [512]byte
		var n int
		if tc.tcp {
			if _, err := io.ReadFull(conn, response[:2]); err != nil {
				t.Fatal(err)
			}
			size := int(binary.BigEndian.Uint16(response[:2]))
			if size > len(response) {
				t.Fatalf("unexpected TCP DNS length %d", size)
			}
			n, err = io.ReadFull(conn, response[:size])
		} else {
			n, err = conn.Read(response[:])
		}
		if err != nil {
			t.Fatal(err)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(response[:n]); err != nil {
			t.Fatal(err)
		}
		if reply.ID != 7 || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
			t.Fatalf("%s: unexpected DNS reply %+v", tc.host, reply)
		}
		ip := netip.AddrFrom4(reply.Answers[0].Body.(*dnsmessage.AResource).A)
		if ip != tc.want {
			t.Fatalf("%s resolved to %s, want %s", tc.host, ip, tc.want)
		}
		if prefix.Contains(ip) {
			if ttl := reply.Answers[0].Header.TTL; ttl != 0 {
				t.Fatalf("synthetic DNS TTL = %d, want 0", ttl)
			}
			fake = ip
		}
	}

	// A resolver may reuse a socket for public and campus queries.
	mixed := tunTestDial(t, ctx, app, false, fallback[0], 53)
	for _, host := range []string{"example.org.", "GcXl.HuSt.EdU.Cn.", "tjmu.edu.cn.example.org."} {
		query := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(host), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}}}
		packet, err := query.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mixed.Write(packet); err != nil {
			t.Fatal(err)
		}
		var buf [512]byte
		n, err := mixed.Read(buf[:])
		if err != nil {
			t.Fatal(err)
		}
		if host == "GcXl.HuSt.EdU.Cn." {
			var reply dnsmessage.Message
			if err := reply.Unpack(buf[:n]); err != nil || len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != campusIP.As4() {
				t.Fatalf("campus reply = %+v, %v", reply, err)
			}
		} else {
			packet[2] |= 0x80
			if !bytes.Equal(packet, buf[:n]) {
				t.Fatalf("public DNS reply altered for %s", host)
			}
		}
	}

	for _, tc := range []struct {
		tcp  bool
		ip   netip.Addr
		port uint16
		want string
	}{
		{true, fallback[0], httpsPort, "direct"},
		{true, fake, port, "tunnel"},
		{true, fake, httpsPort, "direct"},
		{true, publicCampusIP, httpsPort, "direct"},
		{false, hostIP, port, "direct"},
	} {
		conn := tunTestDial(t, ctx, app, tc.tcp, tc.ip, tc.port)
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len(tc.want))
		if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != tc.want {
			t.Fatalf("flow %s returned %q, %v, want %q", netip.AddrPortFrom(tc.ip, tc.port), reply, err, tc.want)
		}
	}

	denied := tunTestDial(t, ctx, app, true, privateCampusIP, httpsPort)
	var reply [1]byte
	if _, err := denied.Read(reply[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("denied private connection read: %v, want EOF", err)
	}

	assertTUNFallbackTrace(t, ctx, events, publicCampusIP.String())

	// Leave a TCP handshake half open as well as established TCP and UDP
	// flows. RunTUN must abort it without waiting for SYN retransmissions.
	handshakeCtx, stopHandshake := context.WithCancel(ctx)
	defer stopHandshake()
	go func() {
		addr := tcpip.FullAddress{Addr: tcpip.AddrFrom4(hostIP.As4()), Port: 8444}
		if conn, err := gonet.DialContextTCP(handshakeCtx, app, addr, header.IPv4ProtocolNumber); err == nil {
			_ = conn.Close()
		}
	}()
	select {
	case <-halfOpen:
	case <-ctx.Done():
		t.Fatal("half-open flow never received its SYN-ACK")
	}
	end := errors.New("test session stopped")
	disconnect(end)
	select {
	case err := <-result:
		if !errors.Is(err, end) {
			t.Fatalf("RunTUN returned %v, want %v", err, end)
		}
	case <-ctx.Done():
		t.Fatal("TUN did not close with active flows")
	}

}

func TestTUNFallbackTraceAcrossTimestamps(t *testing.T) {
	events := make(chan string, 2)
	events <- "DEBUG 2026-01-01T00:00:00.999Z [route] route flow=7 policy=1 source=tun stage=fallback initial=tcp-tunnel status=0x02 next=direct"
	events <- "DEBUG 2026-01-01T00:00:01.000Z [route] route flow=7 policy=1 source=tun stage=final exit=direct fallback=true"
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	assertTUNFallbackTrace(t, ctx, events, "192.0.2.1")
}

func assertTUNFallbackTrace(t *testing.T, ctx context.Context, events <-chan string, rawTarget string) {
	t.Helper()
	var fallbackFlow string
	for {
		select {
		case line := <-events:
			if strings.Contains(line, rawTarget) || strings.Contains(line, "private.example") {
				t.Fatalf("route trace leaked a raw target: %q", line)
			}
			_, trace, ok := strings.Cut(line, " [route] route flow=")
			if !ok {
				continue
			}
			flow, event, _ := strings.Cut(trace, " stage=")
			if strings.HasPrefix(event, "fallback initial=tcp-tunnel status=0x02") {
				fallbackFlow = flow
			}
			if fallbackFlow != "" && flow == fallbackFlow && event == "final exit=direct fallback=true" {
				return
			}
		case <-ctx.Done():
			t.Fatal("missing correlated TUN fallback and final direct exit")
		}
	}
}

func TestRunTUNPreservesDeviceErrors(t *testing.T) {
	readErr := errors.New("device read failed")
	closeErr := errors.New("device close failed")
	router := newRouter(nil, nil, nil, nil)
	defer router.Close()
	connection := &Connection{lifecycle: t.Context(), data: dataSession{router: router, tunReady: true}}
	device := &failedTUNDevice{readErr: readErr, closeErr: closeErr}
	err := connection.RunTUN(t.Context(), device, TUNOptions{
		DNS:          netip.MustParseAddr("192.0.2.53"),
		DomainPrefix: netip.MustParsePrefix("198.18.0.0/24"),
	}, nil)
	var cleanup *TUNCloseError
	if !errors.As(err, &cleanup) || !errors.Is(cleanup, closeErr) || errors.Is(cleanup, readErr) || !errors.Is(err, readErr) || device.closes != 1 {
		t.Fatalf("RunTUN returned %v and device closed %d times", err, device.closes)
	}
}

func TestTUNDNSCampusFailureStaysInCampusView(t *testing.T) {
	for _, server := range []string{"192.0.2.53", "192.0.2.54"} {
		t.Run(server, func(t *testing.T) { testCampusFailure(t, netip.MustParseAddr(server)) })
	}
}

func testCampusFailure(t *testing.T, server netip.Addr) {
	publicDNS := &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		t.Error("campus DNS query reached the public resolver")
		return nil, errors.New("unexpected public DNS query")
	}}
	router := newRouterWithUnderlay(nil, nil, nil, nil, nil, publicDNS)
	defer router.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	connection := &Connection{lifecycle: ctx, data: dataSession{router: router, tunReady: true}}
	device, appLink := net.Pipe()
	defer appLink.Close()
	dnsIP := netip.MustParseAddr("192.0.2.53")
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- connection.RunTUN(ctx, tunTestDevice{device}, TUNOptions{
			DNS: dnsIP, FallbackDNS: []netip.Addr{netip.MustParseAddr("192.0.2.54")}, DomainPrefix: netip.MustParsePrefix("198.18.0.0/24"),
		}, func() { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("TUN stopped before readiness: %v", err)
	case <-ctx.Done():
		t.Fatal("TUN did not start")
	}
	app := tunTestNetwork(t, ctx, appLink, nil)
	client := tunTestDial(t, ctx, app, false, server, 53)
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("service.hust.edu.cn."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(packet); err != nil {
		t.Fatal(err)
	}
	var response [512]byte
	n, err := client.Read(response[:])
	if err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(response[:n]); err != nil {
		t.Fatal(err)
	}
	if reply.RCode != dnsmessage.RCodeServerFailure || len(reply.Answers) != 0 {
		t.Fatalf("unexpected DNS result for unavailable campus view: %+v", reply)
	}
}

type failedTUNDevice struct {
	tunTestDevice
	readErr, closeErr error
	closes            int
}

func (device *failedTUNDevice) ReadPacket([]byte) (int, error) { return 0, device.readErr }
func (device *failedTUNDevice) Close() error {
	device.closes++
	return device.closeErr
}

type tunTestDevice struct{ net.Conn }

func (device tunTestDevice) ReadPacket(p []byte) (int, error)  { return device.Read(p) }
func (device tunTestDevice) WritePacket(p []byte) (int, error) { return device.Write(p) }
func (device tunTestDevice) MTU() uint32                       { return 1400 }

func tunTestNetwork(t *testing.T, ctx context.Context, device net.Conn, halfOpen chan struct{}) *stack.Stack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(32, 1400, "")
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatal(err)
	}
	address := tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{
		Address: tcpip.AddrFrom4([4]byte{192, 0, 2, 10}), PrefixLen: 32,
	}}
	if err := s.AddProtocolAddress(1, address, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	go func() {
		for packet := link.ReadContext(ctx); packet != nil; packet = link.ReadContext(ctx) {
			view := packet.ToView()
			packet.DecRef()
			_, err := device.Write(view.AsSlice())
			view.Release()
			if err != nil {
				return
			}
		}
	}()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 65535)
		var notify sync.Once
		for {
			n, err := device.Read(buf)
			if err != nil {
				return
			}
			ip := header.IPv4(buf[:n])
			if halfOpen != nil && ip.TransportProtocol() == tcp.ProtocolNumber && header.TCP(ip.Payload()).SourcePort() == 8444 {
				notify.Do(func() { close(halfOpen) })
				continue
			}
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(buf[:n])})
			link.InjectInbound(header.IPv4ProtocolNumber, packet)
			packet.DecRef()
		}
	}()
	t.Cleanup(func() {
		_ = device.Close()
		<-readDone
		s.Destroy()
		link.Close()
	})
	return s
}

func tunTestDial(t *testing.T, ctx context.Context, s *stack.Stack, stream bool, ip netip.Addr, port uint16) net.Conn {
	t.Helper()
	addr := tcpip.FullAddress{Addr: tcpip.AddrFrom4(ip.As4()), Port: port}
	var conn net.Conn
	var err error
	if stream {
		conn, err = gonet.DialContextTCP(ctx, s, addr, header.IPv4ProtocolNumber)
	} else {
		conn, err = gonet.DialUDP(s, nil, &addr, header.IPv4ProtocolNumber)
	}
	if err != nil {
		t.Fatal(err)
	}
	if end, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(end)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

type tunTestVPN struct {
	t                *testing.T
	campusIP, hostIP netip.Addr
}

func (v tunTestVPN) dialVPN(_ context.Context, network string, dest netip.AddrPort, d routeDecision) (net.Conn, error) {
	route := d.resource
	if network == "udp4" || network == "udp" {
		if route.AppID != "campus-dns" || dest.String() != "202.114.0.131:53" {
			v.t.Errorf("unexpected tunnel UDP dial to %s via %+v", dest, route)
			return nil, errors.New("unexpected tunnel UDP dial")
		}
		return testDNSAnswers(v.campusIP), nil
	}

	if route.AppID == "denied-tcp" {
		return nil, atrust.ErrTCPTunnelConnectionNotAllowed
	}
	if route.AppID != "private" || route.Host != "private.example" || dest.String() != netip.AddrPortFrom(v.hostIP, 8443).String() {
		v.t.Errorf("unexpected tunnel TCP dial to %s via %+v", dest, route)
		return nil, errors.New("unexpected tunnel TCP dial")
	}
	return tunTestEcho("tunnel"), nil
}

func testPeer(reply func(net.Conn) []byte) net.Conn {
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		if data := reply(peer); data != nil {
			_, _ = peer.Write(data)
		}
	}()
	return client
}

func tunTestEcho(reply string) net.Conn {
	return testPeer(func(conn net.Conn) []byte {
		var request [5]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			return nil
		}
		return []byte(reply)
	})
}

func testDNSAnswers(ips ...netip.Addr) net.Conn {
	return testDNSPeer(func(_ net.Conn, msg *dnsmessage.Message) {
		q := msg.Questions[0]
		if q.Type != dnsmessage.TypeA {
			return
		}
		for _, ip := range ips {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30},
				Body:   &dnsmessage.AResource{A: ip.As4()},
			})
		}
	})
}

// A net.Pipe uses stream framing even when it stands in for a UDP resolver.
func testDNSPeer(answer func(net.Conn, *dnsmessage.Message)) net.Conn {
	return testPeer(func(conn net.Conn) []byte {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return nil
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return nil
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(query); err != nil || len(msg.Questions) != 1 {
			return nil
		}
		msg.Response, msg.RecursionAvailable = true, true
		answer(conn, &msg)
		data, err := msg.Pack()
		if err != nil {
			return nil
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	})
}

func TestTUNDNSQueries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	direct := func(context.Context, string, string) (net.Conn, error) { return tunTestEcho("hello"), nil }
	const fast = "static.hust.edu.cn."
	router := newRouterWithUnderlay(nil, nil, DomainResources{
		"static.hust.edu.cn": {{Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.7")}, Protocol: "tcp", PortMin: 443, PortMax: 443}},
	}, nil, direct, nil)
	defer router.Close()
	started := make(chan struct{}, 2)
	stopped := make(chan struct{}, 2)
	server := func(secondary bool) lookupIPFunc {
		return gatewayLookup(func(ctx context.Context, _ string) (net.Conn, error) {
			return testDNSPeer(func(peer net.Conn, msg *dnsmessage.Message) {
				switch msg.Questions[0].Name.String() {
				case "slow-udp.hust.edu.cn.", "slow-tcp.hust.edu.cn.":
					select {
					case started <- struct{}{}:
					default:
					}
					_, _ = peer.Read(make([]byte, 1))
					stopped <- struct{}{}
				case "missing.hust.edu.cn.":
					msg.RCode = dnsmessage.RCodeNameError
				case "conflict.hust.edu.cn.":
					if !secondary {
						msg.RCode = dnsmessage.RCodeNameError
					}
				case "empty.hust.edu.cn.":
				default:
					t.Errorf("unexpected query %s", msg.Questions[0].Name)
				}
			}), nil
		})
	}
	first, second := server(false), server(true)
	router.campusDNS = []gatewayDNS{{server: "first", udp: first}, {server: "second", tcp: second}}
	connection := &Connection{lifecycle: ctx, data: dataSession{router: router, tunReady: true}}
	device, link := net.Pipe()
	defer link.Close()
	dnsIP := netip.MustParseAddr("192.0.2.53")
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- connection.RunTUN(ctx, tunTestDevice{device}, TUNOptions{DNS: dnsIP, DomainPrefix: netip.MustParsePrefix("198.18.0.0/24")}, func() { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	app := tunTestNetwork(t, ctx, link, nil)
	send := func(c net.Conn, stream bool, id uint16, name string) {
		t.Helper()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		packet, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if stream {
			packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
		}
		if _, err := c.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	check := func(c net.Conn, stream bool, id uint16, code dnsmessage.RCode, answers int) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		var b [512]byte
		var n int
		var err error
		if stream {
			if _, err := io.ReadFull(c, b[:2]); err != nil {
				t.Fatal(err)
			}
			n, err = io.ReadFull(c, b[:binary.BigEndian.Uint16(b[:2])])
		} else {
			n, err = c.Read(b[:])
		}
		if err != nil {
			t.Fatalf("query %d: %v", id, err)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(b[:n]); err != nil || reply.ID != id || reply.RCode != code || len(reply.Answers) != answers {
			t.Fatalf("query %d: reply %+v, err %v", id, reply, err)
		}
	}
	// Keep every source port open. Idle UDP clients must not occupy flow slots.
	for i := range 300 {
		c := tunTestDial(t, ctx, app, false, dnsIP, 53)
		send(c, false, uint16(i), fast)
		check(c, false, uint16(i), dnsmessage.RCodeSuccess, 1)
	}
	for _, stream := range []bool{true, false} {
		c := tunTestDial(t, ctx, app, stream, netip.MustParseAddr("198.51.100.7"), 8443)
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		var b [5]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "hello" {
			t.Fatalf("ordinary flow: %s %v", b, err)
		}
	}
	c := tunTestDial(t, ctx, app, false, dnsIP, 53)
	for name, code := range map[string]dnsmessage.RCode{"missing": dnsmessage.RCodeNameError, "empty": dnsmessage.RCodeSuccess, "conflict": dnsmessage.RCodeServerFailure} {
		send(c, false, 10, name+".hust.edu.cn.")
		check(c, false, 10, code, 0)
	}
	for _, network := range []string{"udp", "tcp"} {
		stream := network == "tcp"
		c := tunTestDial(t, ctx, app, stream, dnsIP, 53)
		send(c, stream, 1, "slow-"+network+".hust.edu.cn.")
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		for id := uint16(2); id < 20; id++ {
			send(c, stream, id, fast)
			check(c, stream, id, dnsmessage.RCodeSuccess, 1)
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("TUN did not stop with pending queries")
	}
	for range 2 {
		select {
		case <-stopped:
		case <-time.After(time.Second):
			t.Fatal("pending upstream DNS read outlived cancellation")
		}
	}
}
