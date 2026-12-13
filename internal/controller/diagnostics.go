// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

// Diagnostics contains only local measurements and fixed labels. Never copy
// errors, user input or remote strings into the shareable view.
type Diagnostics struct {
	Stage, FailedAt, Reason string
	ConnectedAt, StoppedAt  time.Time
	Metrics                 core.HealthSnapshot
}

func (d Diagnostics) Online() time.Duration {
	if d.ConnectedAt.IsZero() {
		return 0
	}
	if !d.StoppedAt.IsZero() {
		return d.StoppedAt.Sub(d.ConnectedAt)
	}
	return time.Since(d.ConnectedAt)
}

// Only the session runner updates progress. TUN joins its monitor before finish.
type progress struct {
	view   Diagnostics
	notify func(Diagnostics)
}

// A synchronous observer may cancel while processing a transition.
func (p *progress) advance(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.stage(name)
	return ctx.Err()
}

func (p *progress) stage(name string) {
	if p == nil || name == p.view.Stage {
		return
	}
	p.view.Stage = name
	if name == "running" {
		p.view.ConnectedAt = time.Now()
	}
	if p.notify != nil {
		p.notify(p.view)
	}
}

func (p *progress) finish(err error) {
	p.view.StoppedAt = time.Now()
	// Policy compilation runs after the initial VIP exchange. Its typed
	// error points back to resources. Preserve the finer probe stage when
	// older tunnel errors group probing and VIP negotiation together.
	var setup *atrust.SetupError
	if errors.As(err, &setup) && setup.Stage == atrust.SetupResources {
		p.view.Stage = string(atrust.SetupResources)
	}
	p.view.Reason = stopReason(err, p.view.Stage)
	if p.view.Reason != "stopped" {
		p.view.FailedAt = p.view.Stage
		switch p.view.Reason {
		case "proxy-restore-failed", "tun-cleanup-failed", "connection-close-failed":
			p.view.FailedAt = "cleanup"
		}
	}
	p.stage("stopped")
}

func stopReason(err error, stage string) string {
	var cleanup *core.TUNCloseError
	var closeErr *ConnectionCloseError
	switch {
	case err == nil || IsOnlyCanceled(err):
		return "stopped"
	case errors.Is(err, ErrSystemProxyRestore):
		return "proxy-restore-failed"
	case errors.As(err, &cleanup):
		return "tun-cleanup-failed"
	case errors.As(err, &closeErr):
		return "connection-close-failed"
	case errors.Is(err, platform.ErrTUNUplink):
		return "uplink-changed"
	case errors.Is(err, systemproxy.ErrRecoveryBlocked):
		return "proxy-recovery-blocked"
	case errors.Is(err, auth.ErrSessionInvalid):
		return "session-invalid"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	switch stage {
	case "gateway":
		return "gateway-failed"
	case "sign-in":
		return "login-failed"
	case "resources":
		return "resources-failed"
	case "probe":
		return "nodes-unavailable"
	case "tunnel":
		return "tunnel-failed"
	case "running":
		return "connection-lost"
	case "listen":
		return "listen-failed"
	case "tun":
		return "tun-failed"
	default:
		return "setup-failed"
	}
}
