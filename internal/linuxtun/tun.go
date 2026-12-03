// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package linuxtun

import (
	"errors"
	"net"
	"net/netip"
)

var ErrDesktopTUN = errors.New("Linux TUN")

type Platform struct {
	Dialer    *net.Dialer
	PublicDNS netip.AddrPort
}
