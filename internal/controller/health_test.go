// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/platform"
)

func TestHealthTransitions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var events []Snapshot
		samples := 0
		fallback := Snapshot{Status: Connected, Mode: ModeSystemProxy, EffectiveMode: ModeManual, ProxyIssue: ErrSystemProxyApply}
		fallback.observe(ctx, time.Second, func(context.Context) Health {
			samples++
			if samples == 5 {
				cancel()
			}
			return Health{ProxyChanged: samples == 2 || samples == 3}
		}, func(s Snapshot) { events = append(events, s) })
		if len(events) != 2 || events[0].Health.Warning() == "" || events[1] != fallback {
			t.Fatal(events)
		}
	})
}

func TestUplinkChangeStopsTUN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		changed := errors.New("route changed")
		status := Snapshot{Status: Connected, Mode: ModeTUN, EffectiveMode: ModeTUN}
		sample := func() Health { return Health{} }
		publish := func(s Snapshot) {
			if s != status {
				t.Errorf("unexpected snapshot: %+v", s)
			}
		}
		err := status.runMonitoredTUN(t.Context(), func(context.Context) error { return changed }, sample, publish, func(ctx context.Context, ready func()) error {
			ready()
			<-ctx.Done()
			return context.Cause(ctx)
		})
		if !errors.Is(err, changed) || !errors.Is(err, platform.ErrTUNUplink) || !errors.Is(err, platform.ErrDesktopTUN) {
			t.Fatal(err)
		}
		started := make(chan struct{})
		done := false
		err = status.runMonitoredTUN(t.Context(), func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			done = true
			return ctx.Err()
		}, sample, publish, func(ctx context.Context, ready func()) error { ready(); <-started; return nil })
		if err != nil || !done {
			t.Fatalf("did not join checker: %v", err)
		}
	})
}

func TestStopReportsCanceledTUNSetupCleanup(t *testing.T) {
	var c Controller
	failure := errors.New("failed to revert split DNS")
	if err := c.startMode(t.Context(), ModeTUN, func(ctx context.Context, _ func(Snapshot)) error {
		<-ctx.Done()
		return desktopOpenError(errors.Join(ctx.Err(), platform.ErrTUNCleanup, failure))
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Stop(t.Context()); !errors.Is(err, failure) {
		t.Fatalf("lost cleanup error: %v", err)
	}
}
