// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux || android

package linuxtun

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/HIkaede/hust-connect/internal/core"
)

const Supported = false

func Prepare(context.Context) (Platform, error) {
	return Platform{}, fmt.Errorf("%w: desktop TUN is unavailable on this platform", ErrDesktopTUN)
}

func (Platform) Open(context.Context, []netip.Prefix, []string) (core.PacketDevice, core.TUNOptions, error) {
	_, err := Prepare(context.Background())
	return nil, core.TUNOptions{}, err
}
