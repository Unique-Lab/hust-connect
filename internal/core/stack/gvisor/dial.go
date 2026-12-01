// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gvisor

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/HIkaede/hust-connect/internal/core/policy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr, route policy.Route) (net.Conn, error) {
	if s.endpoint.client.CanUseTCPTunnel() && !route.EnableTCPPrefL3 {
		return s.endpoint.client.DialTCP(ctx, addr, route)
	}
	return s.dialL3(ctx, tcp.ProtocolNumber, addr.AddrPort(), route)
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr, route policy.Route) (net.Conn, error) {
	return s.dialL3(ctx, udp.ProtocolNumber, addr.AddrPort(), route)
}

// Bind the ephemeral source port and publish its route before Connect can send
// the first SYN. Keep the binding until gVisor finishes closing the endpoint.
func (s *Stack) dialL3(ctx context.Context, proto tcpip.TransportProtocolNumber, dest netip.AddrPort, route policy.Route) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	binder, ok := s.endpoint.l3Conn.(interface {
		BindRoute(uint8, uint16, netip.AddrPort, policy.Route) func()
	})
	if !ok {
		return nil, errors.New("L3 link cannot bind a flow route")
	}
	var wq waiter.Queue
	ep, e := s.gvisorStack.NewEndpoint(proto, header.IPv4ProtocolNumber, &wq)
	if e != nil {
		return nil, errors.New(e.String())
	}
	if e = ep.Bind(tcpip.FullAddress{NIC: NICID}); e != nil {
		ep.Close()
		return nil, errors.New(e.String())
	}
	local, e := ep.GetLocalAddress()
	if e != nil {
		ep.Close()
		return nil, errors.New(e.String())
	}
	dest = netip.AddrPortFrom(dest.Addr().Unmap(), dest.Port())
	release := binder.BindRoute(uint8(proto), local.Port, dest, route)
	terminal := waiter.NewFunctionEntry(waiter.EventHUp, func(waiter.EventMask) { release() })
	wq.EventRegister(&terminal)
	connected, notify := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&connected)
	defer wq.EventUnregister(&connected)
	e = ep.Connect(tcpip.FullAddress{NIC: NICID, Port: dest.Port(), Addr: tcpip.AddrFromSlice(dest.Addr().AsSlice())})
	if _, started := e.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ctx.Done():
			ep.Close()
			release()
			return nil, ctx.Err()
		case <-notify:
			e = ep.LastError()
		}
	}
	if e != nil {
		ep.Close()
		release()
		return nil, errors.New(e.String())
	}
	if proto == tcp.ProtocolNumber {
		return gonet.NewTCPConn(&wq, ep), nil
	}
	return gonet.NewUDPConn(&wq, ep), nil
}
