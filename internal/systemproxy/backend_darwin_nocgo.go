//go:build darwin && !cgo

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import "fmt"

func platformBackend() (backend, error) {
	return nil, fmt.Errorf("%w: macOS proxy support requires a cgo build", ErrUnavailable)
}
