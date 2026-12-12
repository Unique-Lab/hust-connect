// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package core

// HealthSnapshot reports local observations, not an active network probe.
type HealthSnapshot struct {
	UnavailableGroups  int
	Refreshes          uint64
	RefreshFailed      bool
	GatewayCheckFailed bool
	DNSFailed          bool // Last live VPN lookup, excluding cached and static answers.
}

func (c *Connection) Health() HealthSnapshot {
	n, failed := c.control.RefreshStatus()
	return HealthSnapshot{
		UnavailableGroups:  c.stack.transport.UnavailableGroups(),
		Refreshes:          n,
		RefreshFailed:      failed,
		GatewayCheckFailed: c.control.GatewayCheckFailed(),
		DNSFailed:          c.router.dnsFailed.Load(),
	}
}
