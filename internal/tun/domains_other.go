//go:build (!linux && !windows) || android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

func (*tunDNS) configureDomains(Options) (func(), error) { return func() {}, nil }
