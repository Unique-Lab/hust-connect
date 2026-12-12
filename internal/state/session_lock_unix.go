//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func TryLock(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return ErrLockBusy
	}
	return err
}
