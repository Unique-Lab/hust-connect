// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"io"
	"log"
)

func init() {
	// The binding reports stable error codes to Android. Core logs can contain
	// remote data and are not written to Android system logs.
	log.SetOutput(io.Discard)
}
