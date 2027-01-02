// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
)

func TestSessionRefreshPublishesAndPersists(t *testing.T) {
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
	defer c.Close()
	persisted := make(chan []byte, 1)
	retried := make(chan struct{})
	calls := 0
	c.startSessionRefresh(func(ctx context.Context) (auth.LoginResult, error) {
		calls++
		if calls == 1 {
			return auth.LoginResult{SID: "new", Cookies: []auth.Cookie{{Name: "sid", Value: "new"}}}, nil
		}
		close(retried)
		<-ctx.Done()
		return auth.LoginResult{}, ctx.Err()
	}, auth.ClientAuthData{DeviceID: "device", ServerVersionInfo: json.RawMessage(`{"code":0}`)}, func(data []byte, resumed bool) error {
		if !resumed {
			t.Error("refresh cannot supersede another login")
		}
		if sid, err := c.snapshot().sessionSID(); sid.sid != "new" || err != nil {
			t.Errorf("published SID = %v, %v", sid, err)
		}
		persisted <- data
		return nil
	}, time.Millisecond)
	select {
	case <-retried:
		if status := c.SessionRefresh(); status.Count != 1 || status.Failed {
			t.Fatalf("refresh = %d failed=%v", status.Count, status.Failed)
		}
	case <-time.After(time.Second):
		t.Fatal("next refresh did not start")
	}
	if c.SessionRefresh().LastSuccess.IsZero() {
		t.Fatal("successful refresh missing timestamp")
	}
	var saved auth.ClientAuthData
	select {
	case data := <-persisted:
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cookies not persisted")
	}
	if saved.DeviceID != "device" || len(saved.ServerVersionInfo) == 0 || saved.Cookies[0].Value != "new" {
		t.Fatalf("saved = %+v", saved)
	}
}

func TestSessionRefreshPreservesSIDOnTransientFailureAndCancels(t *testing.T) {
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
	defer c.Close()
	second := make(chan struct{})
	calls := 0
	c.startSessionRefresh(func(ctx context.Context) (auth.LoginResult, error) {
		calls++
		if calls == 1 {
			return auth.LoginResult{}, errors.New("temporary network error")
		}
		close(second)
		<-ctx.Done()
		return auth.LoginResult{}, ctx.Err()
	}, auth.ClientAuthData{}, nil, time.Millisecond)
	select {
	case <-second:
		if status := c.SessionRefresh(); status.Count != 0 || !status.Failed {
			t.Fatalf("refresh = %d failed=%v", status.Count, status.Failed)
		}
	case <-time.After(time.Second):
		t.Fatal("no retry")
	}
	if sid, err := c.snapshot().sessionSID(); sid.sid != "old" || err != nil {
		t.Fatalf("SID = %v, %v", sid, err)
	}
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel refresh")
	}
}

func TestSessionRefreshExpiryCancelsControl(t *testing.T) {
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
	defer c.Close()
	c.startSessionRefresh(func(context.Context) (auth.LoginResult, error) {
		return auth.LoginResult{}, auth.ErrSessionInvalid
	}, auth.ClientAuthData{}, nil, time.Millisecond)
	select {
	case <-c.Context().Done():
		if !errors.Is(context.Cause(c.Context()), auth.ErrSessionInvalid) {
			t.Fatalf("cause = %v", context.Cause(c.Context()))
		}
	case <-time.After(time.Second):
		t.Fatal("expiry did not cancel control")
	}
}

func TestRejectHandshakeIgnoresStaleGeneration(t *testing.T) {
	c := NewControl(ControlOptions{})
	defer c.Close()
	c.setSessionSID("new", nil)
	dp := NewDataPlane(t.Context(), &TransportSetup{current: c.snapshot})
	defer dp.Close()
	dp.rejectHandshake(0, "g1", "10.0.0.1:441", auth.ErrSessionInvalid)
	if dp.Err() != nil {
		t.Fatalf("stale generation canceled data plane: %v", dp.Err())
	}
	dp.rejectHandshake(c.snapshot().ticket.generation, "g1", "10.0.0.1:441", auth.ErrSessionInvalid)
	if !errors.Is(dp.Err(), auth.ErrSessionInvalid) {
		t.Fatalf("current generation did not cancel data plane: %v", dp.Err())
	}
}
