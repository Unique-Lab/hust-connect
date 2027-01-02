// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import "os"

const reservationFlags = 0

// Reservations inherit the user's profile ACL. Windows does not expose Unix permission bits.
func privateStore(info os.FileInfo) bool { return info.Mode().IsRegular() }

// FlushFileBuffers is applied to the file itself. Windows cannot sync a directory.
func syncStoreDir(string) error { return nil }
