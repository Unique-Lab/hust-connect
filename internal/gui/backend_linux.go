//go:build !ci && !test_web_driver

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"errors"
	"os"
)

// PrepareDisplay must precede Fyne's initialization of GLFW.
func PrepareDisplay() error {
	return prepareDisplay(waylandHasSeat)
}

func prepareDisplay(hasSeat func() bool) error {
	platform := os.Getenv("FYNE_PLATFORM")
	if platform == "x11" {
		return nil
	}
	if platform != "wayland" && os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("XDG_SESSION_TYPE") != "wayland" && os.Getenv("WAYLAND_SOCKET") == "" {
		return nil
	}
	// WAYLAND_SOCKET supplies a single inherited connection. A probe would
	// consume the descriptor before GLFW can use it.
	if os.Getenv("WAYLAND_SOCKET") == "" && !hasSeat() {
		if platform == "wayland" || os.Getenv("DISPLAY") == "" {
			return errors.New("Wayland unavailable or missing wl_seat. Start in an interactive desktop session")
		}
		return os.Setenv("FYNE_PLATFORM", "x11")
	}
	// Fyne otherwise prefers XWayland on compositors without server decorations.
	return os.Setenv("FYNE_PLATFORM", "wayland")
}
