// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin || linux

package qrdisplay

import (
	"os"

	"golang.org/x/sys/unix"
)

func prepareTerminal(file *os.File) (cols, rows int, restore func()) {
	size, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0, nil
	}
	return int(size.Col), int(size.Row), nil
}
