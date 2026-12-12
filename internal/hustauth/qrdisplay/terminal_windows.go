// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package qrdisplay

import (
	"os"

	"golang.org/x/sys/windows"
)

func prepareTerminal(file *os.File) (cols, rows int, restore func()) {
	handle := windows.Handle(file.Fd())
	var info windows.ConsoleScreenBufferInfo
	var mode uint32
	if windows.GetConsoleScreenBufferInfo(handle, &info) != nil || windows.GetConsoleMode(handle, &mode) != nil {
		return 0, 0, nil
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
		if windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
			return 0, 0, nil
		}
		restore = func() { _ = windows.SetConsoleMode(handle, mode) }
	}
	w := info.Window
	return int(w.Right) - int(w.Left) + 1, int(w.Bottom) - int(w.Top) + 1, restore
}
