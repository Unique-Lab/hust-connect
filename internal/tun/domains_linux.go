//go:build linux && !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"golang.org/x/sys/unix"
	"os"
)

const reservationFlags = unix.O_NOFOLLOW | unix.O_NONBLOCK

func lockReservations(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

func privateStore(info os.FileInfo) bool { return info.Mode().Perm()&0077 == 0 }

func syncStoreDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}
	return nil
}
