// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package netstack

import (
	"errors"
	"io"
	"net"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type Stack struct {
	gvisorStack *stack.Stack

	endpoint *Endpoint
	ip       tcpip.Address
	done     chan struct{}
	readErr  error
}

const NICID tcpip.NICID = 1
const MTU uint32 = 1400
const maxInboundPacketSize = 1500

type packetLink interface {
	io.WriteCloser
	ReadPacket() (*buffer.View, error)
}

type Endpoint struct {
	l3Conn           packetLink
	ignoreWriteError func(error) bool

	dispatcher stack.NetworkDispatcher
}

func (ep *Endpoint) ParseHeader(*stack.PacketBuffer) bool {
	return true
}

func (ep *Endpoint) MTU() uint32 {
	return MTU
}

func (ep *Endpoint) SetMTU(mtu uint32) {
	log.Warnf("netstack", "don't support change MTU from %d to %d", MTU, mtu)
}

func (ep *Endpoint) MaxHeaderLength() uint16 {
	return 0
}

func (ep *Endpoint) LinkAddress() tcpip.LinkAddress {
	return ""
}

func (ep *Endpoint) SetLinkAddress(addr tcpip.LinkAddress) {}

func (ep *Endpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}

func (ep *Endpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.dispatcher = dispatcher
}

func (ep *Endpoint) IsAttached() bool {
	return ep.dispatcher != nil
}

func (ep *Endpoint) Wait() {}

func (ep *Endpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

func (ep *Endpoint) AddHeader(*stack.PacketBuffer) {}

func (ep *Endpoint) Close() {}

func (ep *Endpoint) SetOnCloseAction(func()) {}

// WritePackets sends packets from gVisor to the L3 link.
func (ep *Endpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for i, packetBuffer := range list.AsSlice() {
		if err := writePacket(packetBuffer, ep.l3Conn.Write); err != nil {
			if ep.ignoreWriteError != nil && ep.ignoreWriteError(err) {
				log.Warnf("netstack", "%v", err)
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return i, &tcpip.ErrClosedForSend{}
			}
			log.Errorf("netstack", "L3 link write failed: %v", err)
			return i, &tcpip.ErrAborted{}
		}
	}

	return list.Len(), nil
}

// Borrow contiguous storage for the synchronous write. Only split packets
// need a contiguous view, which gVisor can reclaim as soon as write returns.
func writePacket(pkt *stack.PacketBuffer, write func([]byte) (int, error)) error {
	views, offset := pkt.AsViewList()
	var data []byte
	if first := views.Front(); first != nil && first.Next() == nil {
		data = first.AsSlice()[offset:]
	} else {
		view := pkt.ToView()
		defer view.Release()
		data = view.AsSlice()
	}
	n, err := write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

// The link installs the initial address before packet I/O starts and
// serializes all subsequent address changes with the initial callback.
type stackLink interface {
	packetLink
	AttachIPUpdates(func(net.IP) error) error
}

func NewStack(l3Conn stackLink, ignoreWriteError func(error) bool) (*Stack, error) {
	s := &Stack{done: make(chan struct{})}
	s.gvisorStack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})

	s.endpoint = &Endpoint{
		l3Conn:           l3Conn,
		ignoreWriteError: ignoreWriteError,
	}

	var err error
	if e := s.gvisorStack.CreateNIC(NICID, s.endpoint); e != nil {
		err = errors.New(e.String())
	} else {
		err = l3Conn.AttachIPUpdates(s.updateIP)
	}
	if err != nil {
		_ = l3Conn.Close()
		s.gvisorStack.Destroy()
		return nil, err
	}

	sOpt := tcpip.TCPSACKEnabled(true)
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	cOpt := tcpip.CongestionControlOption("cubic")
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cOpt)
	s.gvisorStack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: NICID})

	go func() {
		s.readErr = s.readPackets()
		close(s.done)
	}()
	return s, nil
}

func (s *Stack) updateIP(ip net.IP) error {
	ip = ip.To4()
	if ip == nil {
		return errors.New("virtual IP update is not IPv4")
	}
	newAddr := tcpip.AddrFromSlice(ip)
	if newAddr == s.ip {
		return nil
	}
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: newAddr, PrefixLen: 32},
		Protocol:          ipv4.ProtocolNumber,
	}
	if err := s.gvisorStack.AddProtocolAddress(NICID, protoAddr, stack.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	if s.ip.Len() != 0 {
		if err := s.gvisorStack.RemoveAddress(NICID, s.ip); err != nil {
			_ = s.gvisorStack.RemoveAddress(NICID, newAddr)
			return errors.New(err.String())
		}
	}
	s.ip = newAddr
	return nil
}

func (s *Stack) Done() <-chan struct{} {
	return s.done
}

// Err returns the packet reader error after Done is closed.
func (s *Stack) Err() error {
	return s.readErr
}

func (s *Stack) Close() {
	_ = s.endpoint.l3Conn.Close()
	<-s.done
	s.gvisorStack.Destroy()
}

func (s *Stack) readPackets() error {
	for {
		payload, err := s.endpoint.l3Conn.ReadPacket()
		if err != nil {
			return err
		}
		if payload.Size() > maxInboundPacketSize {
			payload.Release()
			continue
		}
		packetBuffer := makeInboundPacketBuffer(buffer.MakeWithView(payload))
		s.endpoint.dispatcher.DeliverNetworkPacket(header.IPv4ProtocolNumber, packetBuffer)
		packetBuffer.DecRef()
	}
}

func makeInboundPacketBuffer(data buffer.Buffer) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: data,
	})
}
