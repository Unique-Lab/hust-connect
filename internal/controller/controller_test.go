// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"testing"
	"time"
)

type testPacketDevice struct {
	closes   int
	closeErr error
}

func (*testPacketDevice) ReadPacket([]byte) (int, error)  { panic("unexpected TUN read") }
func (*testPacketDevice) WritePacket([]byte) (int, error) { panic("unexpected TUN write") }
func (*testPacketDevice) MTU() uint32                     { return 1400 }
func (device *testPacketDevice) Close() error {
	device.closes++
	return device.closeErr
}

func TestTUNStartDeviceOwnership(t *testing.T) {
	var c Controller
	closeErr := errors.New("device close failed")
	device := &testPacketDevice{closeErr: closeErr}
	options := Options{Mode: ModeTUN, TUN: &TUNConfig{Device: device}}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.Start(canceled, options); !errors.Is(err, context.Canceled) || device.closes != 0 {
		t.Fatalf("rejected Start returned %v and closed the device %d times", err, device.closes)
	}
	if err := c.Start(t.Context(), options); err != nil {
		t.Fatal(err)
	}
	status := waitForState(t, &c, Disconnected)
	if !errors.Is(status.Err, closeErr) || status.Mode != ModeTUN || device.closes != 1 {
		t.Fatalf("status = %+v, device closed %d times", status, device.closes)
	}
	if err := c.Stop(t.Context()); err != nil || device.closes != 1 {
		t.Fatalf("Stop after failed Start returned %v and device closed %d times", err, device.closes)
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
	if err := c.startMode(t.Context(), ModeManual, func(ctx context.Context, ready func(SessionStatus)) error {
		<-ctx.Done()
		ready(SessionStatus{EffectiveMode: ModeManual}) // A canceled attempt cannot publish Connected.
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
	stopped := make(chan error, 2)
	stopCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() { stopped <- c.Stop(stopCtx) }()
	go func() { stopped <- c.Stop(stopCtx) }()
	waitForState(t, &c, Disconnecting)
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
	if err := c.startMode(t.Context(), ModeSystemProxy, func(ctx context.Context, ready func(SessionStatus)) error {
		ready(SessionStatus{EffectiveMode: ModeManual, ProxyIssue: ErrSystemProxyApply})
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
	if err := c.startMode(t.Context(), ModeManual, func(ctx context.Context, ready func(SessionStatus)) error {
		ready(SessionStatus{EffectiveMode: ModeManual})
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
