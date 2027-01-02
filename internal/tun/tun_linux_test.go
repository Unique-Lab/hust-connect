//go:build linux

// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"encoding/binary"
	"errors"

	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"golang.org/x/net/dns/dnsmessage"
)

func tcpChecksum(ip []byte) uint16 {
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	sum += 6 + uint32(len(ip)-20)
	for i := 20; i+1 < len(ip); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	if len(ip)%2 == 1 {
		sum += uint32(ip[len(ip)-1]) << 8
	}
	for sum > 65535 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func makeTestTCPPacket(src, dst net.IP, sport, dport uint16) []byte {
	p := make([]byte, 40)
	p[0], p[8], p[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(p[2:], 40)
	copy(p[12:16], src.To4())
	copy(p[16:20], dst.To4())

	binary.BigEndian.PutUint16(p[20:], sport)
	binary.BigEndian.PutUint16(p[22:], dport)
	p[32] = 0x50
	p[33] = 0x02
	binary.BigEndian.PutUint16(p[36:], tcpChecksum(p))
	return p
}

func TestReflectTCPRoundTripAndChecksum(t *testing.T) {
	local := net.IPv4(198, 19, 0, 1).To4()
	remote := net.IPv4(198, 19, 0, 10).To4()
	pkt := makeTestTCPPacket(local, remote, 54321, 443)
	if !reflectTCP(pkt, local, remote, 443, 40001) {
		t.Fatal("forward reflectTCP rejected valid packet")
	}
	if !remote.Equal(net.IP(pkt[12:16])) || !local.Equal(net.IP(pkt[16:20])) {
		t.Fatal("IPs not swapped")
	}
	if binary.BigEndian.Uint16(pkt[20:]) != 54321 || binary.BigEndian.Uint16(pkt[22:]) != 40001 {
		t.Fatal("ports not rewritten")
	}
	if tcpChecksum(pkt) != 0 {
		t.Fatalf("invalid forward TCP checksum: %04x", tcpChecksum(pkt))
	}
	// Reply path: src=local, dst=remote, sport=40001, dport=54321
	reply := makeTestTCPPacket(local, remote, 40001, 54321)
	if !reflectTCP(reply, local, remote, 443, 40001) {
		t.Fatal("reverse reflectTCP rejected valid reply")
	}
	if binary.BigEndian.Uint16(reply[20:]) != 443 || binary.BigEndian.Uint16(reply[22:]) != 54321 {
		t.Fatal("reply ports not restored")
	}
	if tcpChecksum(reply) != 0 {
		t.Fatalf("invalid reverse TCP checksum: %04x", tcpChecksum(reply))
	}
}

func TestEncodeUDPIPv4(t *testing.T) {
	src := netip.MustParseAddr("198.19.0.2")
	dst := netip.MustParseAddr("198.19.0.1")
	pkt := dnsutil.EncodeUDPIPv4(src, dst, 53, 55555, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	if len(pkt) != 40 || pkt[0] != 0x45 || pkt[9] != 17 {
		t.Fatalf("unexpected UDP packet: len=%d", len(pkt))
	}
	if binary.BigEndian.Uint16(pkt[20:]) != 53 || binary.BigEndian.Uint16(pkt[22:]) != 55555 {
		t.Fatal("unexpected UDP ports")
	}
}

type loopDevice struct{ net.Conn }

func (d loopDevice) MTU() uint32                       { return 1500 }
func (d loopDevice) ReadPacket(p []byte) (int, error)  { return d.Read(p) }
func (d loopDevice) WritePacket(p []byte) (int, error) { return d.Write(p) }

func TestLinuxPacketLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dev, peer := net.Pipe()
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(4 * time.Second))
	local, dns := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.53")
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, loopDevice{dev}, Options{LocalAddr: local, DNS: dns, DomainPrefix: netip.MustParsePrefix("198.19.0.0/16")}, nil, 0, func(context.Context, string) ([]netip.Addr, bool, time.Duration, error) { return []netip.Addr{dns}, false, 30 * time.Second, nil }, nil, nil)
	}()
	// Send a packet from an unexpected source IP first; it must be ignored
	// rather than overriding the configured LocalAddr.
	rogue := netip.MustParseAddr("192.0.2.99")
	if _, err := peer.Write(makeTestTCPPacket(rogue.AsSlice(), dns.AsSlice(), 2222, 443)); err != nil {
		t.Fatal(err)
	}
	exchange := func(p []byte) []byte {
		t.Helper()
		if _, err := peer.Write(p); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 1500)
		n, err := peer.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return b[:n]
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 123}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("test.example."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}}}
	wire, _ := q.Pack()
	reply := exchange(dnsutil.EncodeUDPIPv4(local, dns, 5555, 53, wire))
	var msg dnsmessage.Message
	if err := msg.Unpack(reply[28:]); err != nil || msg.ID != 123 || len(msg.Answers) != 1 {
		t.Fatalf("DNS: %v %v", msg, err)
	}
	for i := range 129 {
		b := exchange(makeTestTCPPacket(local.AsSlice(), dns.AsSlice(), 2222, uint16(1000+i)))
		if tcpChecksum(b) != 0 {
			t.Fatal("bad TCP checksum")
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("TUN shutdown blocked")
	}
}

func TestIsRetryableAcceptError(t *testing.T) {
	for _, err := range []error{
		syscall.EMFILE,
		syscall.ENFILE,
		syscall.ECONNABORTED,
		syscall.EINTR,
		syscall.EAGAIN,
	} {
		if !isRetryableAcceptError(err) {
			t.Errorf("expected retryable for %v", err)
		}
	}
	for _, err := range []error{
		net.ErrClosed,
		errors.New("fatal accept error"),
	} {
		if isRetryableAcceptError(err) {
			t.Errorf("expected non-retryable for %v", err)
		}
	}
}

func TestLinuxPacketLoopFallbackUDP(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dev, peer := net.Pipe()
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(4 * time.Second))

	local := netip.MustParseAddr("127.0.0.1")
	dnsIP := netip.MustParseAddr("192.0.2.53")
	fallbackIP := netip.MustParseAddr("192.0.2.54")
	prefix := netip.MustParsePrefix("198.19.0.0/24")
	realIP := netip.MustParseAddr("192.0.2.80")
	publicIP := netip.MustParseAddr("198.51.100.80")

	var forwarded []string
	var fwdMu sync.Mutex
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, loopDevice{dev}, Options{
			LocalAddr:    local,
			DNS:          dnsIP,
			FallbackDNS:  []netip.Addr{fallbackIP},
			DomainPrefix: prefix,
		}, nil, 0,
			func(_ context.Context, host string) ([]netip.Addr, bool, time.Duration, error) {
				if host == "broken.example" {
					return nil, true, 0, errors.New("internal failure")
				}
				return []netip.Addr{realIP}, true, 30 * time.Second, nil
			},
			func(host string) bool { return host == "internal.example" || host == "broken.example" },
			func(_ context.Context, network, _ string, dst netip.AddrPort) (net.Conn, error) {
				if network != "udp4" || dst.Addr() != fallbackIP || dst.Port() != 53 {
					t.Errorf("unexpected forward dial %s %s", network, dst)
					return nil, errors.New("unexpected forward")
				}
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					buf := make([]byte, 512)
					n, err := b.Read(buf)
					if err != nil {
						return
					}
					var req dnsmessage.Message
					if err := req.Unpack(buf[:n]); err != nil {
						return
					}
					fwdMu.Lock()
					forwarded = append(forwarded, req.Questions[0].Name.String())
					fwdMu.Unlock()
					req.Response = true
					req.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 45},
						Body:   &dnsmessage.AResource{A: publicIP.As4()},
					}}
					wire, _ := req.Pack()
					_, _ = b.Write(wire)
				}()
				return a, nil
			},
		)
	}()

	ask := func(id uint16, name string) dnsmessage.Message {
		t.Helper()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{
			Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
		}}}
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		pkt := dnsutil.EncodeUDPIPv4(local, fallbackIP, 40000+id, 53, wire)
		if _, err := peer.Write(pkt); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		n, err := peer.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		src, dst, sp, dp, payload, ok := dnsutil.DecodeUDPIPv4(buf[:n])
		if !ok || src != fallbackIP || dst != local || sp != 53 || dp != 40000+id {
			t.Fatalf("unexpected UDP reply header %s:%d -> %s:%d", src, sp, dst, dp)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(payload); err != nil {
			t.Fatal(err)
		}
		return reply
	}

	if r := ask(1, "internal.example"); r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) != 1 || !prefix.Contains(netip.AddrFrom4(r.Answers[0].Body.(*dnsmessage.AResource).A)) || r.Answers[0].Header.TTL != 0 {
		t.Fatalf("internal.example reply = %+v", r)
	}
	if r := ask(2, "broken.example"); r.RCode != dnsmessage.RCodeServerFailure || len(r.Answers) != 0 {
		t.Fatalf("broken.example reply = %+v", r)
	}
	if r := ask(3, "external.example.org"); r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) != 1 || netip.AddrFrom4(r.Answers[0].Body.(*dnsmessage.AResource).A) != publicIP {
		t.Fatalf("external.example.org reply = %+v", r)
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("TUN shutdown blocked")
	}

	fwdMu.Lock()
	defer fwdMu.Unlock()
	if len(forwarded) != 1 || forwarded[0] != "external.example.org." {
		t.Fatalf("forwarded = %v, want [external.example.org.]", forwarded)
	}
}
