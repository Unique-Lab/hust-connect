//go:build !ci && !test_web_driver && (!x11 || wayland)

// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package gui

/*
#cgo pkg-config: wayland-client
#include <wayland-client.h>
#include <string.h>
#include <fcntl.h>

// GLFW v0.1.0-pre.2 calls wl_seat_get_version unconditionally in wl_init.c.
// A headless compositor may legally advertise no seat at all.
static void on_global(void *data, struct wl_registry *registry, uint32_t id,
                      const char *iface, uint32_t version) {
    if (!strcmp(iface, "wl_seat")) *(int *)data = 1;
}
static void on_remove(void *data, struct wl_registry *registry, uint32_t id) {}
static int has_seat(int fd) {
    // libwayland owns the duplicate. Go keeps the original for shutdown.
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (copy < 0) return 0;
    struct wl_display *display = wl_display_connect_to_fd(copy);
    if (!display) return 0;
    struct wl_registry *registry = wl_display_get_registry(display);
    static const struct wl_registry_listener listener = {on_global, on_remove};
    int found = 0;
    if (registry) {
        wl_registry_add_listener(registry, &listener, &found);
        if (wl_display_roundtrip(display) < 0) found = 0;
        wl_registry_destroy(registry);
    }
    wl_display_disconnect(display);
    return found;
}
*/
import "C"

import (
	"net"
	"os"
	"path/filepath"
	"time"
)

func waylandHasSeat() bool {
	path := os.Getenv("WAYLAND_DISPLAY")
	if path == "" {
		path = "wayland-0"
	}
	if !filepath.IsAbs(path) {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			return false
		}
		path = filepath.Join(dir, path)
	}
	deadline := time.Now().Add(time.Second)
	conn, err := net.DialTimeout("unix", path, time.Until(deadline))
	if err != nil {
		return false
	}
	defer conn.Close()
	socket := conn.(*net.UnixConn)
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	// A deadline on the Go descriptor cannot interrupt libwayland's poll.
	// Shut down the shared read side so the roundtrip returns before fallback.
	timer := time.AfterFunc(time.Until(deadline), func() { _ = socket.CloseRead() })
	defer timer.Stop()
	var found bool
	err = raw.Control(func(fd uintptr) { found = C.has_seat(C.int(fd)) != 0 })
	return err == nil && found
}
