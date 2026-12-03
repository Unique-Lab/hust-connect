// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"errors"
	"io"
	"net"
	"net/netip"
)

var ErrDesktopTUN = errors.New("Linux TUN")

type Platform struct {
	Dialer    *net.Dialer
	PublicDNS netip.AddrPort
}

// Attachment describes the raw packet stream and addresses installed by the platform.
type Attachment struct {
	Packets      io.ReadWriteCloser
	MTU          uint32
	DNS          netip.Addr
	DomainPrefix netip.Prefix
}
