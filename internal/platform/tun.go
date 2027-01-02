// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

var (
	ErrDesktopTUN               = errors.New("desktop TUN")
	ErrTUNCleanup               = errors.New("TUN helper cleanup could not be confirmed")
	ErrTUNHelperMissing         = errors.New("TUN helper unavailable")
	ErrTUNHelperProtocol        = errors.New("incompatible TUN helper")
	ErrTUNAuthorizationCanceled = errors.New("TUN authorization was canceled, reconnect and approve the authorization prompt")
	ErrTUNRouteConflict         = errors.New("TUN route conflict")
	ErrTUNDNSConflict           = errors.New("existing DNS policy overlaps campus domains; disconnect the other VPN or use manual proxy mode")
	ErrTUNActive                = errors.New("another HUST Connect TUN session is active or cleaning up; wait for it to disconnect")
	ErrTUNDNS                   = errors.New("TUN DNS unavailable")
	ErrTUNUplink                = errors.New("TUN uplink unavailable or changed")
	ErrTUNPolicy                = errors.New("incompatible TUN policy")
)

type Platform struct {
	Dialer    *net.Dialer
	PublicDNS netip.AddrPort
	check     func(context.Context) error
}

// Attachment describes the raw packet stream and addresses installed by the platform.
type Attachment struct {
	Packets      io.ReadWriteCloser
	Name         string
	MTU          uint32
	LocalAddr    netip.Addr
	DNS          netip.Addr
	DomainPrefix netip.Prefix
}

// Preflight checks local prerequisites without requesting authorization or
// changing network settings. Resource policy is only available at Open.
func Preflight(ctx context.Context) error {
	_, err := Prepare(ctx)
	return err
}

// Check verifies that the prepared dialer still targets the selected uplink.
func (p Platform) Check(ctx context.Context) error {
	if p.check == nil {
		return errors.New("TUN uplink has not been prepared")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return p.check(ctx)
}
