// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
)

func TestTUNStartValidatesBeforeOpeningDevice(t *testing.T) {
	opts := Options{Mode: ModeTUN, TUN: &TUNConfig{
		Open: func(context.Context, []netip.Prefix) (core.PacketDevice, core.TUNOptions, error) {
			t.Error("opened device without a bypass dialer")
			return nil, core.TUNOptions{}, errors.New("unexpected open")
		},
	}}
	var c Controller
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Start(ctx, opts); !errors.Is(err, context.Canceled) || c.State() != (Snapshot{}) {
		t.Fatalf("Start = %v, state = %+v", err, c.State())
	}
	if err := c.Start(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if got := waitForState(t, &c, Disconnected); got.Mode != ModeTUN || got.Err == nil || !strings.Contains(got.Err.Error(), "bypass dialer") || got.CleanupErr != nil {
		t.Fatalf("TUN setup result = %+v", got)
	}
}

func waitForState(t *testing.T, c *Controller, want Status) Snapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		changed := c.Changed()
		snapshot := c.State()
		if snapshot.Status == want {
			return snapshot
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatalf("state is %+v, want %v", c.State(), want)
		}
	}
}

func TestStopDuringConnectionWaitsForCleanup(t *testing.T) {
	var c Controller
	allowCleanup := make(chan struct{})
	if err := c.startMode(t.Context(), ModeManual, func(ctx context.Context, ready func(Snapshot)) error {
		<-ctx.Done()
		ready(Snapshot{Status: Connected, Mode: ModeManual, EffectiveMode: ModeManual}) // A canceled attempt cannot publish Connected.
		select {
		case <-allowCleanup:
		case <-t.Context().Done():
		}
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if got := c.State().Status; got != Connecting {
		t.Fatalf("state = %v, want Connecting", got)
	}
	if err := c.Start(t.Context(), Options{}); err == nil {
		t.Fatal("duplicate Start accepted during login")
	}
	stopped := make(chan error, 2)
	stopCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() { stopped <- c.Stop(stopCtx) }()
	go func() { stopped <- c.Stop(stopCtx) }()
	waitForState(t, &c, Disconnecting)
	expired, stopWaiting := context.WithCancel(t.Context())
	stopWaiting()
	if !errors.Is(c.Stop(expired), context.Canceled) {
		t.Fatal("Stop ignored the wait deadline")
	}
	if err := c.Start(t.Context(), Options{}); err == nil {
		t.Fatal("Start succeeded during cleanup")
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop returned before cleanup: %v", err)
	default:
	}
	close(allowCleanup)
	for range 2 {
		if err := <-stopped; err != nil {
			t.Fatal(err)
		}
	}
	if got := c.State(); got != (Snapshot{Status: Disconnected, Mode: ModeManual}) {
		t.Fatalf("final state = %+v, want clean Disconnected", got)
	}
}

func TestSessionFailureAllowsRestart(t *testing.T) {
	var c Controller
	ended := make(chan struct{})
	sessionErr := errors.New("session expired")
	if err := c.startMode(t.Context(), ModeSystemProxy, func(ctx context.Context, ready func(Snapshot)) error {
		ready(Snapshot{Status: Connected, Mode: ModeSystemProxy, EffectiveMode: ModeManual, ProxyIssue: ErrSystemProxyApply})
		select {
		case <-ended:
			return sessionErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got := waitForState(t, &c, Connected); got.Mode != ModeSystemProxy || got.EffectiveMode != ModeManual || !errors.Is(got.ProxyIssue, ErrSystemProxyApply) {
		t.Fatalf("connected state = %+v, want manual fallback", got)
	}
	close(ended)
	if got := waitForState(t, &c, Disconnected).Err; !errors.Is(got, sessionErr) {
		t.Fatalf("disconnect error = %v, want %v", got, sessionErr)
	}
	if err := c.startMode(t.Context(), ModeManual, func(ctx context.Context, ready func(Snapshot)) error {
		ready(Snapshot{Status: Connected, Mode: ModeManual, EffectiveMode: ModeManual})
		<-ctx.Done()
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if got := waitForState(t, &c, Connected); got.Err != nil || got.ProxyIssue != nil {
		t.Fatalf("restart retained the previous error: %v", got)
	}
	stopCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.Stop(stopCtx); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupFailureSurvivesLateStop(t *testing.T) {
	for _, mode := range []Mode{ModeSystemProxy, ModeTUN} {
		var c Controller
		ctx, cancel := context.WithCancel(t.Context())
		failure := errors.New("failed to restore network")
		if err := c.startMode(ctx, mode, func(ctx context.Context, _ func(Snapshot)) error {
			<-ctx.Done()
			if mode == ModeSystemProxy {
				return &proxyRestoreError{err: failure}
			}
			return errors.Join(ctx.Err(), &core.TUNCloseError{Err: failure})
		}); err != nil {
			t.Fatal(err)
		}
		cancel()
		waitForState(t, &c, Disconnected)
		if err := c.Stop(t.Context()); !errors.Is(err, failure) || !errors.Is(c.State().CleanupErr, failure) {
			t.Fatalf("late stop: %v %+v", err, c.State())
		}
	}
}

func TestTUNRuntimeAndCleanupAreIndependent(t *testing.T) {
	readErr := errors.New("device read")
	closeErr := errors.New("device close")
	for _, tc := range []struct{ run, cleanup error }{
		{readErr, closeErr}, {readErr, nil}, {context.Canceled, nil}, {context.Canceled, closeErr},
	} {
		var c Controller
		if err := c.startMode(t.Context(), ModeTUN, func(context.Context, func(Snapshot)) error {
			if tc.cleanup != nil {
				return errors.Join(tc.run, &core.TUNCloseError{Err: tc.cleanup})
			}
			return tc.run
		}); err != nil {
			t.Fatal(err)
		}
		s := waitForState(t, &c, Disconnected)
		if errors.Is(s.Err, readErr) != (tc.run == readErr) || !errors.Is(s.CleanupErr, tc.cleanup) || errors.Is(s.CleanupErr, readErr) || !errors.Is(c.Stop(t.Context()), tc.cleanup) {
			t.Fatalf("run=%v cleanup=%v state=%+v", tc.run, tc.cleanup, s)
		}
	}
}

func TestPreviousReadyCannotPublishToNextAttempt(t *testing.T) {
	var c Controller
	var previous func(Snapshot)
	for range 50 {
		started := make(chan func(Snapshot), 1)
		if err := c.startMode(t.Context(), ModeManual, func(ctx context.Context, ready func(Snapshot)) error {
			started <- ready
			<-ctx.Done()
			return ctx.Err()
		}); err != nil {
			t.Fatal(err)
		}
		current := <-started
		if previous != nil {
			previous(Snapshot{Status: Connected, Mode: ModeSystemProxy, EffectiveMode: ModeSystemProxy})
		}
		if s := c.State(); s.Status != Connecting {
			t.Fatalf("late ready: %+v", s)
		}
		if err := c.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}
		previous = current
	}
}

func TestStopPreservesConcurrentFailure(t *testing.T) {
	for _, mode := range []Mode{ModeManual, ModeSystemProxy, ModeTUN} {
		var c Controller
		failure := errors.New("transport failed")
		if err := c.startMode(t.Context(), mode, func(ctx context.Context, ready func(Snapshot)) error {
			ready(Snapshot{Status: Connected, Mode: mode, EffectiveMode: mode})
			<-ctx.Done()
			return errors.Join(ctx.Err(), failure)
		}); err != nil {
			t.Fatal(err)
		}
		waitForState(t, &c, Connected)
		if err := c.Stop(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(c.State().Err, failure) {
			t.Errorf("%s lost failure: %v", mode, c.State().Err)
		}
	}
}

func TestDiagnosticFailureAndReset(t *testing.T) {
	var c Controller
	for _, tc := range []struct {
		mode  Mode
		stage string
	}{{ModeManual, "listen"}, {ModeTUN, "prepare"}} {
		opts := Options{Mode: tc.mode, StateFile: t.TempDir() + "/state", HTTPAddr: "private.invalid:bad", SOCKSAddr: "127.0.0.1:0", TUN: &TUNConfig{}}
		if err := c.Start(t.Context(), opts); err != nil {
			t.Fatal(err)
		}
		got := waitForState(t, &c, Disconnected).Diagnostics
		if got.Stage != "stopped" || got.FailedAt != tc.stage || got.Reason == "stopped" || got.Reason == "" || got.Online() != 0 {
			t.Fatalf("unexpected result %+v", got)
		}
	}
}
