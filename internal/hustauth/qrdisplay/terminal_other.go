// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !darwin && !linux && !windows

package qrdisplay

import "os"

func prepareTerminal(*os.File) (int, int, func()) { return 0, 0, nil }
