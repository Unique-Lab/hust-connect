// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build (!linux && !windows) || android

package platform

import (
	"context"
	"fmt"
	"net/netip"
)

const Supported = false

func Prepare(context.Context) (Platform, error) {
	return Platform{}, fmt.Errorf("%w: desktop TUN is unavailable on this platform", ErrDesktopTUN)
}

func (Platform) Open(context.Context, []netip.Prefix, []string) (Attachment, error) {
	_, err := Prepare(context.Background())
	return Attachment{}, err
}
