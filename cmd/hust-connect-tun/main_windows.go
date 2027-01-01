// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"os"
)

func main() {
	if err := platform.RunWindowsHelper(os.Args[1:]); err != nil {
		os.Exit(1)
	}
}
