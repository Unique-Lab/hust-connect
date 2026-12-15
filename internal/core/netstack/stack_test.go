// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package netstack

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func TestWritePacket(t *testing.T) {
	for _, split := range []bool{false, true} {
		options := stack.PacketBufferOptions{ReserveHeaderBytes: 16}
		if split {
			options.Payload = buffer.MakeWithData([]byte{3, 4})
		}
		pkt := stack.NewPacketBuffer(options)
		hdr := pkt.NetworkHeader().Push(2)
		hdr[0], hdr[1] = 1, 2
		want := []byte{1, 2}
		if split {
			want = append(want, 3, 4)
		}
		err := writePacket(pkt, func(data []byte) (int, error) {
			if !bytes.Equal(data, want) || !split && &data[0] != &hdr[0] {
				t.Errorf("split=%t: wrong bytes or unexpected copy: %x", split, data)
			}
			return len(data) - 1, nil
		})
		pkt.DecRef()
		if err != io.ErrShortWrite {
			t.Fatalf("short packet write = %v", err)
		}
	}
}

type invalidAddressLink struct{ pipePacketLink }

func (invalidAddressLink) AttachIPUpdates(apply func(net.IP) error) error {
	return apply(net.IPv6loopback)
}

func TestStackClosesLinkOnInitialAddressFailure(t *testing.T) {
	reader, writer := net.Pipe()
	defer writer.Close()
	s, err := NewStack(invalidAddressLink{pipePacketLink{reader}}, nil)
	if err == nil {
		s.Close()
		t.Fatal("accepted invalid initial address")
	}
	if err := reader.SetDeadline(time.Time{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("link not closed: %v", err)
	}
}

func TestStackCloseUnblocksPacketReader(t *testing.T) {
	reader, writer := net.Pipe()
	defer writer.Close()
	stack, err := NewStack(pipePacketLink{reader}, nil)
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

type pipePacketLink struct{ net.Conn }

func (l pipePacketLink) AttachIPUpdates(apply func(net.IP) error) error {
	return apply(net.IPv4(192, 0, 2, 10))
}

func (l pipePacketLink) ReadPacket() (*buffer.View, error) {
	var packet [maxInboundPacketSize]byte
	n, err := l.Read(packet[:])
	if err != nil {
		return nil, err
	}
	return buffer.NewViewWithData(packet[:n]), nil
}

type packetReader struct {
	io.WriteCloser
	packets [][]byte
}

func (r *packetReader) ReadPacket() (*buffer.View, error) {
	if len(r.packets) == 0 {
		return nil, io.EOF
	}
	p := r.packets[0]
	r.packets = r.packets[1:]
	return buffer.NewViewWithData(p), nil
}

type packetRecorder struct {
	stack.NetworkDispatcher
	packets [][]byte
}

func (r *packetRecorder) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	r.packets = append(r.packets, bytes.Join(pkt.AsSlices(), nil))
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

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriter) Close() error                { return nil }

func BenchmarkEndpointWrite(b *testing.B) {
	for _, split := range []bool{false, true} {
		name := "single"
		reserve := 0
		if split {
			name = "split"
			reserve = 64
		}
		b.Run(name, func(b *testing.B) {
			payload := buffer.MakeWithData(make([]byte, 1200))
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{ReserveHeaderBytes: reserve, Payload: payload})
			if split {
				pkt.NetworkHeader().Push(20)
			}
			var packets stack.PacketBufferList
			packets.PushBack(pkt)
			defer packets.DecRef()
			ep := Endpoint{l3Conn: &packetReader{WriteCloser: discardWriter{}}}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ep.WritePackets(packets); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
