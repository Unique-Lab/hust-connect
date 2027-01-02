// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"golang.org/x/sys/windows"
	"os"
)

const reservationFlags = 0

func lockReservations(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 0xffffffff, 0xffffffff, &windows.Overlapped{})
}

// Reservations inherit the user's profile ACL. Windows does not expose Unix permission bits.
func privateStore(info os.FileInfo) bool { return info.Mode().IsRegular() }

// FlushFileBuffers is applied to the file itself. Windows cannot sync a directory.
func syncStoreDir(string) error { return nil }
