// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

// Health is local evidence, not a reachability probe. It never includes
// endpoints, account information, authentication material or helper output.
type Health struct {
	core.HealthSnapshot
	ProxyChanged      bool
	DomainFull        bool
	DomainWriteFailed bool
}

func (h Health) Warning() string {
	var issues []string
	if h.GatewayCheckFailed {
		issues = append(issues, "Additional gateway identity check failed. Disconnect and verify the gateway with your administrator.")
	}
	if h.ProxyChanged {
		issues = append(issues, "System proxy changed or unavailable. Check settings and reconnect.")
	}
	if h.UnavailableGroups != 0 {
		issues = append(issues, fmt.Sprintf("Reconnecting VPN groups (%d).", h.UnavailableGroups))
	}
	if h.DNSFailed {
		issues = append(issues, "VPN DNS lookup failed.")
	}
	if h.RefreshFailed {
		issues = append(issues, "Session refresh failed. Retrying.")
	}
	if h.DomainFull {
		issues = append(issues, "TUN address pool full. Use Manual proxy for new domains.")
	}
	if h.DomainWriteFailed {
		issues = append(issues, "Cannot save TUN addresses. Check available disk space.")
	}
	return strings.Join(issues, " ")
}

// ProxyWarning describes a nonfatal issue after the connection is ready.
// Joined errors may also include private platform details.
func ProxyWarning(err error) string {
	switch {
	case errors.Is(err, systemproxy.ErrRecoveryBlocked):
		return "Desktop proxy recovery is pending. Check settings or run hust-connect --recover-system-proxy."
	case errors.Is(err, ErrSystemProxyRestore):
		return "Local proxy is available but system proxy cleanup is incomplete. Check your desktop proxy settings."
	case errors.Is(err, ErrSystemProxyApply):
		return "Could not enable the system proxy. Local proxy is available."
	case errors.Is(err, ErrSystemProxyPrepare):
		return "Could not prepare the system proxy. Local proxy is available."
	default:
		return ""
	}
}

func (status Snapshot) observeProxy(ctx context.Context, conn proxyConnection, proxy proxyTransaction, publish func(Snapshot)) {
	var nextCheck time.Time
	var changed bool
	status.observe(ctx, 5*time.Second, func(ctx context.Context) Health {
		if status.EffectiveMode == ModeSystemProxy && !time.Now().Before(nextCheck) {
			check, cancel := context.WithTimeout(ctx, 5*time.Second)
			changed = proxy.Check(check) != nil
			cancel()
			nextCheck = time.Now().Add(30 * time.Second)
		}
		return Health{HealthSnapshot: conn.Health(), ProxyChanged: changed}
	}, publish)
}

// Report transitions only. The caller joins this loop before releasing any
// of the platform resources it samples.
func (status Snapshot) observe(ctx context.Context, interval time.Duration, sample func(context.Context) Health, publish func(Snapshot)) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			h := sample(ctx)
			if ctx.Err() != nil {
				return
			}
			if h != status.Health {
				status.Health = h
				publish(status)
			}
		}
	}
}
