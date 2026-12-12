//go:build !ci && !test_web_driver

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"errors"
	"os"

	"fyne.io/fyne/v2"
	"github.com/go-gl/glfw/v3.4/glfw"
)

// PrepareClientFrame must precede Fyne's initialization of GLFW.
func PrepareClientFrame(native bool) (bool, error) {
	return prepareClientFrame(native, waylandHasSeat)
}

func prepareClientFrame(native bool, hasSeat func() bool) (bool, error) {
	platform := os.Getenv("FYNE_PLATFORM")
	if platform == "x11" {
		return false, nil
	}
	if platform != "wayland" && os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("XDG_SESSION_TYPE") != "wayland" && os.Getenv("WAYLAND_SOCKET") == "" {
		return false, nil
	}
	// WAYLAND_SOCKET supplies a single inherited connection. A probe would
	// consume the descriptor before GLFW can use it.
	if os.Getenv("WAYLAND_SOCKET") == "" && !hasSeat() {
		if platform == "wayland" || os.Getenv("DISPLAY") == "" {
			return false, errors.New("Wayland unavailable or missing wl_seat. Start in an interactive desktop session")
		}
		return false, os.Setenv("FYNE_PLATFORM", "x11")
	}
	// Fyne otherwise prefers XWayland on compositors without server decorations.
	if err := os.Setenv("FYNE_PLATFORM", "wayland"); err != nil {
		return false, err
	}
	if native {
		return false, nil
	}
	glfw.InitHint(glfw.WaylandLibdecor, glfw.WaylandDisableLibdecor)
	return true, nil
}

func frameMinimizer(w fyne.Window) func() {
	// Fyne's GLFW window exposes a scoped context, which identifies the native window.
	ctx, ok := w.(interface{ RunWithContext(func()) })
	if !ok {
		return nil
	}
	return func() {
		ctx.RunWithContext(func() {
			if viewport := glfw.GetCurrentContext(); viewport != nil {
				viewport.Iconify()
			}
		})
	}
}
