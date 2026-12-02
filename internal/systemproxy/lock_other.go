//go:build !linux && !windows && !darwin

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

func lock(string) (func(), error) { return nil, ErrUnavailable }
