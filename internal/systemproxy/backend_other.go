//go:build android || (!linux && !windows && !darwin)

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import "os"

func proxyConfigDir() (string, error) { return os.UserConfigDir() }

func platformBackend() (backend, error) { return nil, ErrUnavailable }
