//go:build !ci && !test_web_driver && x11 && !wayland

// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package gui

func waylandHasSeat() bool { return false }
