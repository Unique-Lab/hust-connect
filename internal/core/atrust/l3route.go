// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net/netip"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type flowRouteKey struct {
	protocol  uint8
	localPort uint16
	dst       netip.AddrPort
}

func (c *L3Conn) BindRoute(proto uint8, localPort uint16, dst netip.AddrPort, route policy.Route) func() {
	key := flowRouteKey{proto, localPort, dst}
	rule := &policy.IPResource{AppID: route.AppID, NodeGroupID: route.NodeGroupID, EnableTCPPrefL3: route.EnableTCPPrefL3}
	c.l3Tunnel.flowRoutes.Store(key, rule)
	return func() { c.l3Tunnel.flowRoutes.CompareAndDelete(key, rule) }
}

func (t *L3Tunnel) selectL3Resource(meta packetMeta, protocol string, port int) (policy.IPResource, bool) {
	ip, ok := netip.AddrFromSlice(meta.dstIP)
	if ok {
		key := flowRouteKey{uint8(meta.proto), meta.srcPort, netip.AddrPortFrom(ip.Unmap(), meta.dstPort)}
		if rule, bound := t.flowRoutes.Load(key); bound {
			return *rule.(*policy.IPResource), true
		}
	}
	return matchL3IPResource(t.resourceIndex, meta.dstIP, protocol, port)
}
