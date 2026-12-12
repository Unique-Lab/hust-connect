// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import "net/netip"

type flowRouteKey struct {
	protocol  uint8
	localPort uint16
	dst       netip.AddrPort
}

func (c *L3Conn) BindRoute(proto uint8, localPort uint16, dst netip.AddrPort, route L3Route) func() {
	key := flowRouteKey{proto, localPort, dst}
	rule := &route
	c.l3Tunnel.flowRoutes.Store(key, rule)
	return func() { c.l3Tunnel.flowRoutes.CompareAndDelete(key, rule) }
}

func (c *L3Conn) selectL3Resource(meta packetMeta, protocol string, port int) (L3Route, bool) {
	key := flowRouteKey{uint8(meta.proto), meta.srcPort, netip.AddrPortFrom(netip.AddrFrom4(meta.dstIP), meta.dstPort)}
	if rule, bound := c.l3Tunnel.flowRoutes.Load(key); bound {
		return *rule.(*L3Route), true
	}
	if c.lookupL3Route == nil {
		return L3Route{}, false
	}
	return c.lookupL3Route(key.dst.Addr(), protocol, port)
}
