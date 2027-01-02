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
	h := c.data.health()
	refresh := c.control.SessionRefresh()
	h.Refreshes, h.RefreshFailed = refresh.Count, refresh.Failed
	h.LastSessionRefresh = refresh.LastSuccess
	h.LastNodeRefresh = c.control.LastNodeRefresh()
	h.GatewayCheckFailed = c.control.GatewayCheckFailed()
	return h
}

func (d dataSession) health() HealthSnapshot {
	stats := d.stack.Stats()
	hits, misses := d.router.dnsStats()
	return HealthSnapshot{
		TrackedFlows:   stats.TrackedFlows,
		DNSCacheHits:   hits,
		DNSCacheMisses: misses,
		DNSFailed:      d.router.dnsFailed.Load(),
	}
}
