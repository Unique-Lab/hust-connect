//go:build !windows && !darwin && !linux && !freebsd && !openbsd && !netbsd && !dragonfly

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import "os"

func TryLock(*os.File) error { return os.ErrInvalid }
