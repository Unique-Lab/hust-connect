// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net"
	"testing"
)

func TestNewClientPreservesUnderlayDialer(t *testing.T) {
	dialer := &net.Dialer{}
	client := NewControl(ControlOptions{UnderlayDialer: dialer})
	t.Cleanup(client.Close)
	if client.underlayDialer != dialer {
		t.Fatal("custom underlay dialer was not installed")
	}
}
