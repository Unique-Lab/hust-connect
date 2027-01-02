//go:build !linux || android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// PacketDevice transfers one complete raw IP packet per call. It supports one
// reader and one writer concurrently. Close unblocks both. WritePacket
// follows io.Writer ownership rules.
type PacketDevice interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) (int, error)
	MTU() uint32
	Close() error
}

// TUNCloseError separates platform cleanup from the event that stopped I/O.
type TUNCloseError struct{ Err error }

func (e *TUNCloseError) Error() string { return "close TUN device: " + e.Err.Error() }
func (e *TUNCloseError) Unwrap() error { return e.Err }

func CloseTUNDevice(device PacketDevice) error {
	if err := device.Close(); err != nil {
		return &TUNCloseError{Err: err}
	}
	return nil
}

const NICID tcpip.NICID = 1

func makeInboundPacketBuffer(data buffer.Buffer) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: data})
}

func writePacket(packet *stack.PacketBuffer, write func([]byte) (int, error)) error {
	size := packet.Size()
	if size == 0 {
		return nil
	}
	view := packet.ToView()
	defer view.Release()
	n, err := write(view.AsSlice())
	if err != nil {
		return err
	}
	if n != size {
		return io.ErrShortWrite
	}
	return nil
}

// RunTUN owns device and serves IPv4 packets until cancellation or device I/O failure.
func RunTUN(ctx context.Context, device PacketDevice, mtu uint32, ready func(), dns netip.Addr, serveDNS func(context.Context, net.PacketConn), handle func(context.Context, string, netip.AddrPort, net.Conn)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	deviceClosed := make(chan error, 1)
	context.AfterFunc(ctx, func() {
		deviceClosed <- CloseTUNDevice(device)
	})
	result := func(closeErr error) error {
		if closeErr != nil {
			return errors.Join(context.Cause(ctx), closeErr)
		}
		return context.Cause(ctx)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(256, mtu, "")
	defer link.Close()
	defer s.Destroy()
	for _, err := range []tcpip.Error{
		s.CreateNIC(NICID, link),
		s.SetPromiscuousMode(NICID, true),
		s.SetSpoofing(NICID, true),
	} {
		if err != nil {
			cancel(errors.New(err.String()))
			return result(<-deviceClosed)
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: NICID})

	const maxFlows = 256
	var flows sync.WaitGroup
	// One bound socket handles every virtual DNS datagram. No connected
	// endpoint or flow slot survives a reply for an idle source port.
	dnsConn, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: NICID, Addr: tcpip.AddrFrom4(dns.As4()), Port: 53}, nil, ipv4.ProtocolNumber)
	if err != nil {
		cancel(fmt.Errorf("bind TUN DNS: %w", err))
		return result(<-deviceClosed)
	}
	flows.Go(func() {
		defer dnsConn.Close()
		serveDNS(ctx, dnsConn)
		if ctx.Err() == nil {
			cancel(errors.New("TUN DNS listener stopped"))
		}
	})

	var admission sync.Mutex
	slots := make(chan struct{}, maxFlows)
	admit := func() bool {
		admission.Lock()
		defer admission.Unlock()
		if ctx.Err() != nil {
			return false
		}
		select {
		case slots <- struct{}{}:
			flows.Add(1)
			return true
		default:
			return false
		}
	}
	release := func() {
		<-slots
		flows.Done()
	}
	serve := func(network string, id stack.TransportEndpointID, conn net.Conn) {
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		handle(ctx, network, id.Local, conn)
	}

	tcpForwarder := tcp.NewForwarder(s, 0, maxFlows, func(request *tcp.ForwarderRequest) {
		if !admit() {
			request.Complete(false)
			return
		}
		defer release()
		id := request.ID()
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		request.Complete(err != nil && ctx.Err() == nil)
		if err == nil {
			serve("tcp", id, gonet.NewTCPConn(&queue, endpoint))
		}
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(s, func(request *udp.ForwarderRequest) bool {
		if !admit() {
			return false
		}
		id := request.ID()
		var queue waiter.Queue
		endpoint, err := request.CreateEndpoint(&queue)
		if err != nil {
			release()
			return false
		}
		go func() {
			defer release()
			serve("udp", id, gonet.NewUDPConn(&queue, endpoint))
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	flows.Go(func() {
		for ctx.Err() == nil {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			err := writePacket(packet, device.WritePacket)
			packet.DecRef()
			if err != nil {
				cancel(fmt.Errorf("write TUN packet: %w", err))
				return
			}
		}
	})

	if ready != nil && ctx.Err() == nil {
		ready()
	}
	packets := make([]byte, 65535)
	for ctx.Err() == nil {
		n, err := device.ReadPacket(packets)
		if err == nil && (n <= 0 || n > len(packets)) {
			err = fmt.Errorf("invalid packet size %d", n)
		}
		if err != nil {
			cancel(fmt.Errorf("read TUN packet: %w", err))
			break
		}
		if n < header.IPv4MinimumSize || header.IPVersion(packets[:n]) != header.IPv4Version {
			continue
		}
		packet := makeInboundPacketBuffer(buffer.MakeWithData(packets[:n]))
		link.InjectInbound(header.IPv4ProtocolNumber, packet)
		packet.DecRef()
	}

	closeErr := <-deviceClosed
	// Synchronize with admission before Wait. A TCP forwarder may still be
	// registering its handshake endpoint; abort it once it becomes visible.
	admission.Lock()
	admission.Unlock()
	flowsDone := make(chan struct{})
	go func() {
		flows.Wait()
		close(flowsDone)
	}()
	stopHandshakes := time.NewTicker(10 * time.Millisecond)
	defer stopHandshakes.Stop()
	for {
		select {
		case <-flowsDone:
			return result(closeErr)
		case <-stopHandshakes.C:
			for _, endpoint := range s.RegisteredEndpoints() {
				endpoint.Abort()
			}
		}
	}
}
