// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"errors"
	"fmt"
	"testing"
)

func TestAuthTimeoutDropsOnlyMatchingErrors(t *testing.T) {
	for _, tt := range []struct {
		name      string
		err       error
		wantDrops uint64
	}{
		{"wrapped timeout", fmt.Errorf("flow: %w", errL3TunnelAuthTimeout), 1},
		{"success", nil, 0},
		{"unrelated text", errors.New(errL3TunnelAuthTimeout.Error()), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := newConntrackMgr()
			ct := m.getOrCreate(m.epoch, packetMeta{}, "app")
			ct.authDone, ct.authErr = true, tt.err
			conn := &l3TunnelConn{conntrackMgr: m, writeFrameHook: func([]byte) error { return nil }}
			plane := &DataPlane{setup: TransportSetup{ctx: t.Context()}, groups: map[string]*l3Group{"group": {conn: conn}}}
			err := plane.writePacket(makeUDPPacket(12345, 53), ct.key, "app", "group")
			wantErr := tt.err
			if tt.wantDrops == 1 {
				wantErr = nil
			}
			if got := plane.packetDrops.totals[l3DropAuthTimeout].Load(); got != tt.wantDrops || err != wantErr {
				t.Fatalf("writePacket returned %v with %d timeout drops", err, got)
			}
		})
	}
}
