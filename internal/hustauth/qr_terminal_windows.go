// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func terminalSize(file *os.File) (cols, rows int) {
	if file != nil {
		var info windows.ConsoleScreenBufferInfo
		if err := windows.GetConsoleScreenBufferInfo(windows.Handle(file.Fd()), &info); err == nil {
			return int(info.Window.Right) - int(info.Window.Left) + 1, int(info.Window.Bottom) - int(info.Window.Top) + 1
		}
	}
	return 0, 0
}

func probeTerminalCapabilities(context.Context, *os.File) string { return "" }

func enableTerminalColors(output io.Writer) (func(), error) {
	file, ok := output.(*os.File)
	if !ok {
		return func() {}, nil
	}
	handle := windows.Handle(file.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil || mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return func() {}, nil
	}
	if err := windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(handle, mode) }, nil
}
