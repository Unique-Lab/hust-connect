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
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"log"
)

type Stack struct {
	gvisorStack *stack.Stack

	endpoint *Endpoint
	ipMu     sync.Mutex
	ip       tcpip.Address
	done     chan struct{}
	readErr  error
}

const NICID tcpip.NICID = 1
const MTU uint32 = 1400
const maxInboundPacketSize = 1500

type packetLink interface {
	io.WriteCloser
	ReadPacket() ([]byte, error)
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
	log.Printf("don't support change MTU from %d to %d", MTU, mtu)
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
		buf := joinPacketSlices(packetBuffer.AsSlices())

		if _, err := ep.l3Conn.Write(buf); err != nil {
			if ep.ignoreWriteError != nil && ep.ignoreWriteError(err) {
				log.Printf("%v", err)
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return i, &tcpip.ErrClosedForSend{}
			}
			log.Printf("L3 link write failed: %v", err)
			return i, &tcpip.ErrAborted{}
		}
	}

	return list.Len(), nil
}

// joinPacketSlices may borrow from the packet until the synchronous write returns.
func joinPacketSlices(slices [][]byte) []byte {
	if len(slices) == 1 {
		return slices[0]
	}
	return bytes.Join(slices, nil)
}

func NewStack(ip net.IP, l3Conn packetLink, ignoreWriteError func(error) bool) (*Stack, error) {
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

	tcpipErr := s.gvisorStack.CreateNIC(NICID, s.endpoint)
	if tcpipErr != nil {
		_ = l3Conn.Close()
		s.gvisorStack.Destroy()
		return nil, errors.New(tcpipErr.String())
	}

	addr := tcpip.AddrFromSlice(ip)
	s.ip = addr
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   addr,
			PrefixLen: 32,
		},
		Protocol: ipv4.ProtocolNumber,
	}

	tcpipErr = s.gvisorStack.AddProtocolAddress(NICID, protoAddr, stack.AddressProperties{})
	if tcpipErr != nil {
		_ = l3Conn.Close()
		s.gvisorStack.Destroy()
		return nil, errors.New(tcpipErr.String())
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

func (s *Stack) UpdateIP(ip net.IP) error {
	ip = ip.To4()
	if ip == nil {
		return errors.New("virtual IP update is not IPv4")
	}
	newAddr := tcpip.AddrFromSlice(ip)
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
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
	if err := s.gvisorStack.RemoveAddress(NICID, s.ip); err != nil {
		_ = s.gvisorStack.RemoveAddress(NICID, newAddr)
		return errors.New(err.String())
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
		if len(payload) > maxInboundPacketSize {
			continue
		}
		packetBuffer := makeInboundPacketBuffer(payload)
		s.endpoint.dispatcher.DeliverNetworkPacket(header.IPv4ProtocolNumber, packetBuffer)
		packetBuffer.DecRef()
	}
}

func makeInboundPacketBuffer(data []byte) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(data),
	})
}
