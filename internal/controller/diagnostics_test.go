// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/platform"
)

func TestDiagnosticStopCauses(t *testing.T) {
	private := errors.New("private platform message")
	for _, tc := range []struct {
		err              error
		reason, failedAt string
	}{
		{nil, "stopped", ""},
		{context.Canceled, "stopped", ""},
		{errors.Join(private, auth.ErrSessionInvalid), "session-invalid", "running"},
		{errors.Join(context.Canceled, &proxyRestoreError{private}), "proxy-restore-failed", "cleanup"},
		{&core.TUNCloseError{Err: private}, "tun-cleanup-failed", "cleanup"},
		{errors.Join(platform.ErrTUNUplink, private), "uplink-changed", "running"},
		{private, "connection-lost", "running"},
	} {
		p := progress{}
		p.stage("running")
		p.finish(tc.err)
		if d := p.view; d.Stage != "stopped" || d.Reason != tc.reason || d.FailedAt != tc.failedAt {
			t.Errorf("reason %s: %+v", tc.reason, d)
		}
	}
}

func TestDiagnosticOnlineDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var history []Diagnostics
		p := progress{notify: func(d Diagnostics) { history = append(history, d) }}
		p.stage("prepare")
		time.Sleep(time.Minute)
		p.stage("running")
		time.Sleep(7 * time.Second)
		p.stage("running")
		time.Sleep(3 * time.Second)
		p.finish(nil)
		time.Sleep(time.Hour)
		if len(history) != 3 || history[0].Online() != 0 || history[2].Online() != 10*time.Second {
			t.Fatal(history)
		}
	})
}

func TestCanceledCloseIsNotNormalStop(t *testing.T) {
	err := errors.Join(context.Canceled, &ConnectionCloseError{Err: context.Canceled})
	if IsOnlyCanceled(err) || stopReason(err, "running") != "connection-close-failed" {
		t.Fatal("cancellation masked a cleanup failure")
	}
}

func TestDiagnosticPolicyFailure(t *testing.T) {
	p := progress{}
	p.stage("tunnel")
	p.finish(&atrust.SetupError{Stage: atrust.SetupResources, Err: errors.New("private policy")})
	if p.view.Reason != "resources-failed" || p.view.FailedAt != "resources" {
		t.Fatalf("policy misclassified: %+v", p.view)
	}
}

func TestCancelDuringPrepare(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stages []string
	err := Run(ctx, Options{Mode: ModeTUN, TUN: &TUNConfig{}, OnDiagnostics: func(d Diagnostics) {
		stages = append(stages, d.Stage)
		if d.Stage == "prepare" {
			cancel()
		}
	}}, func(Snapshot) { t.Fatal("published after cancellation") })
	if !errors.Is(err, context.Canceled) || len(stages) != 2 || stages[1] != "stopped" {
		t.Fatalf("stages=%v err=%v", stages, err)
	}
}

// A Stop racing the synchronous observer must not deadlock on the controller
// mutex, publish a partial terminal snapshot, or proceed to login.
func TestStopWhilePublishingStage(t *testing.T) {
	var c Controller
	entered := make(chan struct{})
	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	socks, web := freeProxyAddresses(t)
	opts := Options{Mode: ModeManual, HTTPAddr: web, SOCKSAddr: socks, StateFile: t.TempDir() + "/session"}
	opts.OnDiagnostics = func(d Diagnostics) {
		view := c.State()
		switch d.Stage {
		case "gateway":
			if view.Status != Connecting || view.Diagnostics.Stage != "gateway" {
				t.Error("torn connecting state")
			}
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
			}
		case "stopped":
			if view.Status != Disconnecting || view.Diagnostics.Stage == "stopped" {
				t.Error("terminal state published before teardown completed")
			}
		case "running", "sign-in":
			t.Error("advanced after Stop")
		}
	}
	if err := c.Start(ctx, opts); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stopped := make(chan error, 1)
	go func() { stopped <- c.Stop(ctx) }()
	waitForState(t, &c, Disconnecting)
	close(release)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	s := c.State()
	if s.Status != Disconnected || s.Err != nil || s.Diagnostics.Reason != "stopped" || s.Diagnostics.FailedAt != "" || s.Diagnostics.Online() != 0 {
		t.Fatalf("wrong stopped state: %+v", s)
	}
}
