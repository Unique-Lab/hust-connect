// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net/netip"
	"testing"
)

func TestL3DomainFlowsSharingDestinationKeepTheirRoutes(t *testing.T) {
	tunnel := &DataPlane{}
	link := &L3Conn{l3Tunnel: tunnel}
	dst := netip.MustParseAddrPort("192.0.2.9:443")
	meta := packetMeta{proto: 6, dstIP: dst.Addr().As4(), dstPort: 443}
	releaseFirst := link.BindRoute(6, 1030, dst, L3Route{AppID: "alpha", NodeGroupID: "one"})
	releaseSecond := link.BindRoute(6, 1031, dst, L3Route{AppID: "beta", NodeGroupID: "two"})
	defer releaseSecond()
	check := func(port uint16, app, group string) {
		t.Helper()
		meta.srcPort = port
		r, ok := link.selectL3Resource(meta, "tcp", 443)
		if ok != (app != "") || r.AppID != app || r.NodeGroupID != group {
			t.Fatalf("port %d: %+v (%v)", port, r, ok)
		}
	}
	other := tunnel.NewL3Conn(nil)
	meta.srcPort = 1030
	if _, ok := other.selectL3Resource(meta, "tcp", 443); ok {
		t.Fatal("route leaked into a separate link")
	}
	check(1030, "alpha", "one")
	check(1031, "beta", "two")
	releaseNext := link.BindRoute(6, 1030, dst, L3Route{AppID: "gamma", NodeGroupID: "three"})
	releaseFirst()
	check(1030, "gamma", "three")
	releaseNext()
	check(1030, "", "")
}

func TestReusedTupleCannotReuseOtherApplicationToken(t *testing.T) {
	m := newConntrackMgr()
	original := m.getOrCreate(m.epoch, testPacketKey("tuple"), "old")
	original.authStarted = true
	m.completeAuth(m.epoch, original.authID, "old-token", nil)
	newFlow := m.getOrCreate(m.epoch, testPacketKey("tuple"), "new")
	if newFlow.authID == original.authID || newFlow.connectToken != "" || m.getByID(original.authID) != nil {
		t.Fatal("old authorization survived tuple reuse")
	}
}
