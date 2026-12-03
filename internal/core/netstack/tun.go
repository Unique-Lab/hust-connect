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

// RunTUN owns device and serves IPv4 packets until cancellation or device I/O failure.
func RunTUN(ctx context.Context, device PacketDevice, mtu uint32, ready func(), handle func(context.Context, string, netip.AddrPort, net.Conn)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	deviceClosed := make(chan error, 1)
	context.AfterFunc(ctx, func() {
		deviceClosed <- device.Close()
	})
	result := func(closeErr error) error {
		if closeErr != nil {
			return errors.Join(context.Cause(ctx), fmt.Errorf("close TUN device: %w", closeErr))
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
		destination := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
		handle(ctx, network, destination, conn)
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

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for ctx.Err() == nil {
			packet := link.ReadContext(ctx)
			if packet == nil {
				return
			}
			payload := joinPacketSlices(packet.AsSlices())
			n, err := device.WritePacket(payload)
			packet.DecRef()
			if err == nil && n != len(payload) {
				err = io.ErrShortWrite
			}
			if err != nil {
				cancel(fmt.Errorf("write TUN packet: %w", err))
				return
			}
		}
	}()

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
		packet := makeInboundPacketBuffer(packets[:n])
		link.InjectInbound(header.IPv4ProtocolNumber, packet)
		packet.DecRef()
	}

	closeErr := <-deviceClosed
	<-writerDone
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
