// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"net"
)

type DialContextFunc func(context.Context, string, string) (net.Conn, error)

// UnderlayDialer provides network connections used to reach the VPN server.
// Implementations must be safe for concurrent use. The caller owns the
// dialer lifecycle; clients do not close it.
type UnderlayDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}
