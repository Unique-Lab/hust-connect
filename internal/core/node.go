// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/netstack"
)

type nodeStack struct {
	*netstack.Stack
	transport *atrust.DataPlane
	link      *atrust.L3Conn
}

func newNodeStack(transport *atrust.DataPlane, policy policySnapshot) (*nodeStack, error) {
	ip, err := transport.IP()
	if err != nil {
		return nil, err
	}
	link := transport.NewL3Conn(func(destination netip.Addr, protocol string, port int) (atrust.L3Route, bool) {
		return matchL3IPResource(policy.ip, destination, protocol, port)
	})
	stack, err := netstack.NewStack(ip, link, func(err error) bool {
		return errors.Is(err, atrust.ErrResourceNotFound)
	})
	if err != nil {
		return nil, err
	}
	if err := link.AttachIPUpdates(stack.UpdateIP); err != nil {
		stack.Close()
		return nil, err
	}
	return &nodeStack{Stack: stack, transport: transport, link: link}, nil
}

func (s *nodeStack) Close() {
	s.transport.Close()
	s.Stack.Close()
}

func (s *nodeStack) dialVPN(ctx context.Context, network string, dest netip.AddrPort, decision routeDecision) (net.Conn, error) {
	route := decision.resource
	if decision.kind == routeTCP {
		return s.transport.DialTCP(ctx, dest, atrust.TCPRoute{
			AppID: route.AppID, NodeGroupID: route.NodeGroupID, Host: route.Host, AddrPretend: route.AddrPretend,
		})
	}
	l3 := atrust.L3Route{AppID: route.AppID, NodeGroupID: route.NodeGroupID}
	return s.Stack.DialL3(ctx, network, dest, func(proto uint8, srcPort uint16, dst netip.AddrPort) func() {
		return s.link.BindRoute(proto, srcPort, dst, l3)
	})
}

func (s *nodeStack) Stats() atrust.TransportStats { return s.transport.Stats() }
