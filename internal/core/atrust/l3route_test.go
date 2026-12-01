// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net"
	"net/netip"
	"testing"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

func TestL3DomainFlowsSharingDestinationKeepTheirRoutes(t *testing.T) {
	tunnel := &L3Tunnel{}
	link := &L3Conn{l3Tunnel: tunnel}
	dst := netip.MustParseAddrPort("192.0.2.9:443")
	meta := packetMeta{proto: 6, dstIP: net.ParseIP("192.0.2.9"), dstPort: 443}
	releaseFirst := link.BindRoute(6, 1030, dst, policy.Route{AppID: "alpha", NodeGroupID: "one"})
	releaseSecond := link.BindRoute(6, 1031, dst, policy.Route{AppID: "beta", NodeGroupID: "two"})
	defer releaseSecond()
	check := func(port uint16, app, group string) {
		t.Helper()
		meta.srcPort = port
		r, ok := tunnel.selectL3Resource(meta, "tcp", 443)
		if ok != (app != "") || r.AppID != app || r.NodeGroupID != group {
			t.Fatalf("port %d: %+v (%v)", port, r, ok)
		}
	}
	check(1030, "alpha", "one")
	check(1031, "beta", "two")
	releaseNext := link.BindRoute(6, 1030, dst, policy.Route{AppID: "gamma", NodeGroupID: "three"})
	releaseFirst()
	check(1030, "gamma", "three")
	releaseNext()
	check(1030, "", "")
}

func TestReusedTupleCannotReuseOtherApplicationToken(t *testing.T) {
	m := newConntrackMgr()
	original := m.getOrCreate("tuple", "old", "group")
	m.completeAuth(original.authID, "old-token", nil)
	newFlow := m.getOrCreate("tuple", "new", "group")
	if newFlow.authID == original.authID || newFlow.connectToken != "" || m.getByID(original.authID) != nil {
		t.Fatal("old authorization survived tuple reuse")
	}
}
