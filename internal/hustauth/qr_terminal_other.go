// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !windows

package hustauth

import "io"

func enableTerminalColors(io.Writer) (func(), error) {
	return func() {}, nil
}
