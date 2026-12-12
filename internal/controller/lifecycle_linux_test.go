// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
)

func TestRapidProxyRestartReleasesResources(t *testing.T) {
	opts := Options{Mode: ModeManual, SOCKSAddr: "127.0.0.1:0", HTTPAddr: "127.0.0.1:0", StateFile: filepath.Join(t.TempDir(), "session.json")}
	cycle := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		err := runProxySession(ctx, opts, nil, func(Snapshot) { cancel() }, nil, func(context.Context, core.Options) (proxyConnection, error) { return &localTestConnection{}, nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	count := func() (int, int) {
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Skip(err)
		}
		return len(fds), runtime.NumGoroutine()
	}
	cycle()
	fd, g := count()
	for range 50 {
		cycle()
	}
	until := time.Now().Add(2 * time.Second)
	for {
		nowFD, nowG := count()
		if nowFD <= fd && nowG <= g {
			t.Logf("50 restarts: fd %d -> %d, goroutines %d -> %d", fd, nowFD, g, nowG)
			return
		}
		if time.Now().After(until) {
			t.Fatalf("fd %d -> %d, goroutines %d -> %d", fd, nowFD, g, nowG)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
