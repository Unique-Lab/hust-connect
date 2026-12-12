//go:build !ci && !test_web_driver && (!x11 || wayland)

// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnresponsiveWaylandFallsBack(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "wl"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("WAYLAND_DISPLAY", "wl")
	t.Setenv("WAYLAND_SOCKET", "")
	os.Unsetenv("WAYLAND_SOCKET")
	t.Setenv("DISPLAY", ":12")
	t.Setenv("FYNE_PLATFORM", "")
	received := make(chan int64, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- 0
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		n, _ := io.Copy(io.Discard, conn)
		received <- n
	}()
	start := time.Now()
	frame, err := PrepareClientFrame(false)
	listener.Close()
	if <-received == 0 || err != nil || frame || os.Getenv("FYNE_PLATFORM") != "x11" || time.Since(start) >= 2500*time.Millisecond {
		t.Errorf("probe did not fall back in time: %v", err)
	}
}
