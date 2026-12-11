// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !darwin && !linux && !windows

package hustauth

import (
	"context"
	"os"
)

func terminalSize(*os.File) (int, int) { return 0, 0 }

func probeTerminalCapabilities(context.Context, *os.File) string { return "" }
