//go:build !ci && !test_web_driver

// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"os"
	"testing"
)

func TestPreferWayland(t *testing.T) {
	t.Setenv("DISPLAY", ":12")
	t.Setenv("WAYLAND_SOCKET", "")
	t.Setenv("WAYLAND_DISPLAY", "wayland-1")
	t.Setenv("FYNE_PLATFORM", "")
	if err := prepareDisplay(func() bool { return true }); err != nil || os.Getenv("FYNE_PLATFORM") != "wayland" {
		t.Error("dual backend not pinned to Wayland")
	}
	t.Setenv("FYNE_PLATFORM", "x11")
	if err := prepareDisplay(func() bool { t.Fatal("probed explicit X11"); return true }); err != nil {
		t.Error("ignored explicit X11")
	}
}

func TestMissingWaylandSeat(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("WAYLAND_SOCKET", "")
	t.Setenv("FYNE_PLATFORM", "")
	t.Setenv("DISPLAY", ":12")
	missing := func() bool { return false }
	if err := prepareDisplay(missing); err != nil || os.Getenv("FYNE_PLATFORM") != "x11" {
		t.Fatal("no X11 fallback")
	}
	t.Setenv("FYNE_PLATFORM", "wayland")
	if err := prepareDisplay(missing); err == nil {
		t.Error("ignored explicit Wayland failure")
	}
	t.Setenv("DISPLAY", "")
	t.Setenv("FYNE_PLATFORM", "")
	if err := prepareDisplay(missing); err == nil {
		t.Error("started without a usable display")
	}
}

func TestInheritedWaylandSocketIsNotConsumed(t *testing.T) {
	t.Setenv("FYNE_PLATFORM", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("WAYLAND_SOCKET", "42")
	if err := prepareDisplay(func() bool { t.Fatal("probe consumed inherited socket"); return false }); err != nil || os.Getenv("FYNE_PLATFORM") != "wayland" {
		t.Fatalf("native frame with inherited socket: %v", err)
	}
}
