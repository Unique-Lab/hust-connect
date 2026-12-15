// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestTCPWithoutHalfClose(t *testing.T) {
	a, peerA := net.Pipe()
	b, peerB := net.Pipe()
	defer a.Close()
	defer b.Close()
	defer peerA.Close()
	defer peerB.Close()
	done := make(chan struct{})
	go func() {
		TCP(a, b, a)
		close(done)
	}()
	peerA.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relay did not close both sides after EOF without half-close support")
	}
	peerB.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peerB.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("peer read error = %v, want EOF", err)
	}
}
