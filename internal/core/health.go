// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "time"

// HealthSnapshot reports local observations, not an active network probe.
type HealthSnapshot struct {
	LastSessionRefresh, LastNodeRefresh time.Time
	TrackedFlows                        int
	DNSCacheHits, DNSCacheMisses        uint64
	Refreshes                           uint64
	RefreshFailed                       bool
	GatewayCheckFailed                  bool
	DNSFailed                           bool // Last live VPN lookup, excluding cached and static answers.
}

func (c *Connection) Health() HealthSnapshot {
	refresh := c.control.SessionRefresh()
	hits, misses := c.router.dnsStats()
	return HealthSnapshot{
		LastSessionRefresh: refresh.LastSuccess,
		LastNodeRefresh:    c.control.LastNodeRefresh(),
		Refreshes:          refresh.Count,
		RefreshFailed:      refresh.Failed,
		GatewayCheckFailed: c.control.GatewayCheckFailed(),
		TrackedFlows:       c.transport.Stats().TrackedFlows,
		DNSCacheHits:       hits,
		DNSCacheMisses:     misses,
		DNSFailed:          c.router.dnsFailed.Load(),
	}
}
