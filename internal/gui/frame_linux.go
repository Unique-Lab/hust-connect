//go:build !ci && !test_web_driver

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"os"
	"strings"

	"fyne.io/fyne/v2"
	"github.com/go-gl/glfw/v3.4/glfw"
)

// PrepareClientFrame must precede Fyne's initialization of GLFW.
func PrepareClientFrame() bool {
	if os.Getenv("WAYLAND_DISPLAY") == "" && !strings.EqualFold(os.Getenv("XDG_SESSION_TYPE"), "wayland") {
		return false
	}
	// libdecor can choose server decorations even for a Fyne splash window.
	glfw.InitHint(glfw.WaylandLibdecor, glfw.WaylandDisableLibdecor)
	return true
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
