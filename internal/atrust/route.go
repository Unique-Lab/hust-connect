// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import "errors"

var ErrResourceNotFound = errors.New("resource not found")

type TCPRoute struct {
	AppID, NodeGroupID string
	Host               string
	AddrPretend        bool
}

type L3Route struct {
	AppID, NodeGroupID string
}
