//go:build !linux

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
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

const nicID tcpip.NICID = 1

// Only the first packet may block. Retain the views through the synchronous
// write, then release them even on a short write or disconnect.
func writeQueued(ctx context.Context, link *channel.Endpoint, device PacketDevice) error {
	writer, batch := device.(PacketBatchWriter)
	limit := 1
	if batch {
		limit = max(1, writer.BatchSize())
	}
	views := make([]*buffer.View, limit)
	data := make([][]byte, limit)
	for ctx.Err() == nil {
		packet := link.ReadContext(ctx)
		if packet == nil {
			return nil
		}
		n := 0
		for {
			if packet.Size() != 0 {
				views[n] = packet.ToView()
				data[n] = views[n].AsSlice()
				n++
			}
			packet.DecRef()
			if n == limit || ctx.Err() != nil {
				break
			}
			packet = link.Read()
			if packet == nil {
				break
			}
		}
		var err error
		if n == 1 {
			var written int
			written, err = device.WritePacket(data[0])
			if err == nil && written != len(data[0]) {
				err = io.ErrShortWrite
			}
		} else if n > 1 {
			err = writer.WritePackets(data[:n])
		}
		for i := 0; i < n; i++ {
			views[i].Release()
			views[i] = nil
			data[i] = nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func runPlatformTUN(ctx context.Context, cancel context.CancelCauseFunc, device PacketDevice, mtu uint32, ready func(), options Options, resolver *tunDNS, handle flowHandler) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	link := channel.New(256, mtu, "")
	defer link.Close()
	defer s.Destroy()
	for _, err := range []tcpip.Error{
		s.CreateNIC(nicID, link),
		s.SetPromiscuousMode(nicID, true),
		s.SetSpoofing(nicID, true),
	} {
		if err != nil {
			cancel(errors.New(err.String()))
			return
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})

	var flows sync.WaitGroup
	// One bound socket handles every virtual DNS datagram. No connected
	// endpoint or flow slot survives a reply for an idle source port.
	dnsConn, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFrom4(options.DNS.As4()), Port: 53}, nil, ipv4.ProtocolNumber)
	if err != nil {
		cancel(fmt.Errorf("bind TUN DNS: %w", err))
		return
	}
	flows.Go(func() {
		defer dnsConn.Close()
		resolver.serveUDP(ctx, dnsConn)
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
			handle(ctx, "tcp", id.Local, gonet.NewTCPConn(&queue, endpoint))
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
			handle(ctx, "udp", id.Local, gonet.NewUDPConn(&queue, endpoint))
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)

	flows.Go(func() {
		if err := writeQueued(ctx, link, device); err != nil {
			cancel(fmt.Errorf("write TUN packet: %w", err))
		}
	})

	readPackets(ctx, cancel, device, ready, func(data []byte) error {
		if len(data) >= header.IPv4MinimumSize && header.IPVersion(data) == header.IPv4Version {
			packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(header.IPv4ProtocolNumber, packet)
			packet.DecRef()
		}
		return nil
	})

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
			return
		case <-stopHandshakes.C:
			for _, endpoint := range s.RegisteredEndpoints() {
				endpoint.Abort()
			}
		}
	}
}
