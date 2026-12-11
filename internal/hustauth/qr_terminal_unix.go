// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build darwin || linux

package hustauth

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func terminalSize(file *os.File) (cols, rows int) {
	if file != nil {
		if size, err := unix.IoctlGetWinsize(int(file.Fd()), unix.TIOCGWINSZ); err == nil {
			return int(size.Col), int(size.Row)
		}
	}
	return 0, 0
}

func probeTerminalCapabilities(ctx context.Context, output *os.File) string {
	input, err := os.Stdin.Stat()
	if err != nil {
		return ""
	}
	target, err := output.Stat()
	if err != nil || !os.SameFile(input, target) {
		return ""
	}
	fd := int(os.Stdin.Fd())
	foreground, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP)
	if err != nil || foreground != unix.Getpgrp() || ctx.Err() != nil {
		return ""
	}
	settings, err := unix.IoctlGetTermios(fd, getTerminalSettings)
	if err != nil {
		return ""
	}
	probeSettings := *settings
	// Read escape sequences without Enter while leaving Ctrl+C active.
	probeSettings.Lflag &^= unix.ICANON | unix.ECHO
	probeSettings.Cc[unix.VMIN] = 0
	probeSettings.Cc[unix.VTIME] = 0
	if err := unix.IoctlSetTermios(fd, setTerminalSettings, &probeSettings); err != nil {
		return ""
	}
	defer unix.IoctlSetTermios(fd, setTerminalSettings, settings)
	if _, err := output.WriteString("\x1b]1337;Capabilities\x1b\\"); err != nil {
		return ""
	}

	const timeout = 250 * time.Millisecond
	deadline := time.Now().Add(timeout)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var reply [1024]byte
	used := 0
	for ctx.Err() == nil && used < len(reply) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		// Bound the wait between cancellation checks when login fails early.
		wait := min(20, int((remaining+time.Millisecond-1)/time.Millisecond))
		ready, err := unix.Poll(poll, wait)
		if err == unix.EINTR || (err == nil && ready == 0) {
			continue
		}
		if err != nil || poll[0].Revents&unix.POLLIN == 0 {
			break
		}
		n, err := unix.Read(fd, reply[used:])
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		if err != nil || n == 0 {
			break
		}
		used += n
		if match := osc1337Capabilities.FindSubmatch(reply[:used]); match != nil {
			return string(match[1])
		}
	}
	return ""
}
