// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gvisor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/HIkaede/hust-connect/internal/core/policy"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

var joinedPacketSink []byte

func TestJoinPacketSlicesPreservesContent(t *testing.T) {
	slices := [][]byte{{0x45, 0x00}, {}, {0x12, 0x34, 0x56}, {0x78}}
	want := []byte{0x45, 0x00, 0x12, 0x34, 0x56, 0x78}
	if got := joinPacketSlices(slices); !bytes.Equal(got, want) {
		t.Fatalf("joinPacketSlices() = % X, want % X", got, want)
	}
}

func TestInboundPacketBufferPreservesReadBytes(t *testing.T) {
	buf := []byte{0x45, 0x00, 0x12, 0x34, 0x00, 0x00}
	const bytesRead = 4
	packet := makeInboundPacketBuffer(buf, bytesRead)
	defer packet.DecRef()
	got := joinPacketSlices(packet.AsSlices())
	if !bytes.Equal(got[:bytesRead], buf[:bytesRead]) {
		t.Fatalf("packet prefix = % X, want % X", got[:bytesRead], buf[:bytesRead])
	}
}

func TestInboundPacketBufferExcludesUnreadCapacity(t *testing.T) {
	buf := []byte{0x45, 0x00, 0x12, 0x34, 0xde, 0xad}
	const bytesRead = 4
	packet := makeInboundPacketBuffer(buf, bytesRead)
	defer packet.DecRef()

	got := joinPacketSlices(packet.AsSlices())
	if !bytes.Equal(got, buf[:bytesRead]) {
		t.Fatalf("packet = % X, want only read bytes % X", got, buf[:bytesRead])
	}
}

func TestJoinPacketSlicesAllocatesOnce(t *testing.T) {
	slices := [][]byte{make([]byte, 20), make([]byte, 20), make([]byte, 1160)}
	if allocs := testing.AllocsPerRun(1000, func() { joinedPacketSink = joinPacketSlices(slices) }); allocs != 1 {
		t.Fatalf("joinPacketSlices allocations = %v, want 1", allocs)
	}
}

func BenchmarkJoinPacketSlices(b *testing.B) {
	slices := [][]byte{make([]byte, 20), make([]byte, 20), make([]byte, 1160)}
	b.ReportAllocs()
	b.SetBytes(1200)
	for i := 0; i < b.N; i++ {
		joinedPacketSink = joinPacketSlices(slices)
	}
}

type pipeClient struct {
	conn net.Conn
}

func (c pipeClient) IP() (net.IP, error) {
	return net.IPv4(192, 0, 2, 10).To4(), nil
}

func (c pipeClient) CanUseTCPTunnel() bool {
	return false
}

func (c pipeClient) DialTCP(context.Context, *net.TCPAddr, policy.Route) (net.Conn, error) {
	return nil, errors.New("unexpected TCP tunnel dial")
}

func (c pipeClient) NewL3Conn() (io.ReadWriteCloser, error) {
	return c.conn, nil
}

func TestStackCloseUnblocksPacketReader(t *testing.T) {
	reader, writer := net.Pipe()
	defer writer.Close()
	stack, err := NewStack(pipeClient{conn: reader})
	if err != nil {
		t.Fatal(err)
	}

	stack.Close()
	select {
	case <-stack.Done():
		if err := stack.Err(); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("packet reader error = %v, want closed pipe", err)
		}
	default:
		t.Fatal("packet reader still running after Close")
	}
}

type packetReader struct {
	io.ReadWriteCloser
	packets [][]byte
}

func (r *packetReader) Read(buf []byte) (int, error) {
	if len(r.packets) == 0 {
		return 0, io.EOF
	}
	p := r.packets[0]
	r.packets = r.packets[1:]
	if len(buf) < len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(buf, p), nil
}

type packetRecorder struct {
	stack.NetworkDispatcher
	packets [][]byte
}

func (r *packetRecorder) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	r.packets = append(r.packets, joinPacketSlices(pkt.AsSlices()))
}

func TestReadPacketsContinuesAfterOversizedDatagram(t *testing.T) {
	nextPacket := []byte{0x45, 0x00}
	reader := &packetReader{packets: [][]byte{make([]byte, maxInboundPacketSize+1), nextPacket}}
	recorder := new(packetRecorder)
	s := &Stack{endpoint: &Endpoint{l3Conn: reader, dispatcher: recorder}}
	if err := s.readPackets(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if len(recorder.packets) != 1 || !bytes.Equal(recorder.packets[0], nextPacket) {
		t.Fatalf("delivered packets: %x", recorder.packets)
	}
}
