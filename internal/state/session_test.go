// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newLogin(ctx context.Context, path string) func([]byte) error {
	save := sessionSaver(ctx, path, "", [32]byte{})
	return func(data []byte) error { return save(data, false) }
}

func TestSessionSaverRespectsExternalChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	save := newLogin(t.Context(), path)
	if err := save([]byte("A")); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, []byte("external")); err != nil {
		t.Fatal(err)
	}
	if err := save([]byte("refreshed")); err != nil {
		t.Fatal(err)
	}
	if data, err := Load(path); err != nil || string(data) != "external" {
		t.Fatalf("external session changed: %q, %v", data, err)
	}
	save = newLogin(t.Context(), path)
	if err := save([]byte("B")); err != nil {
		t.Fatal(err)
	}
	if err := ClearSession(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if err := save([]byte("refreshed")); err != nil {
		t.Fatal(err)
	}
	if data, err := Load(path); err != nil || data != nil {
		t.Fatalf("deleted session restored: %q, %v", data, err)
	}
}

func TestSessionSaverConcurrentLoginAndRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	a, b := newLogin(t.Context(), path), newLogin(t.Context(), path)
	if err := a([]byte("A")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a([]byte("A refreshed")) }()
	err := b([]byte("B"))
	if refreshErr := <-done; refreshErr != nil {
		t.Fatal(refreshErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if data, err := Load(path); err != nil || string(data) != "B" {
		t.Fatalf("new login overwritten: %q, %v", data, err)
	}
}

func TestSessionSaverFailedLoginCannotReclaimOwnership(t *testing.T) {
	// A directory at the target makes the final atomic rename fail after
	// the callback has acquired the lock and published its owner token.
	path := filepath.Join(t.TempDir(), "session.json")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	a := newLogin(t.Context(), path)
	if err := a([]byte("A")); err == nil {
		t.Fatal("login unexpectedly saved over a directory")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := newLogin(t.Context(), path)([]byte("B")); err != nil {
		t.Fatal(err)
	}
	if err := a([]byte("A refreshed")); err != nil {
		t.Fatal(err)
	}
	if data, err := Load(path); err != nil || string(data) != "B" {
		t.Fatalf("failed writer reclaimed session: %q, %v", data, err)
	}
}

func TestSessionSaverStopsWaitingForBusyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	lock, _, err := openSessionLock(t.Context(), path+".session.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := newLogin(ctx, path)([]byte("login")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended save: %v", err)
	}
	if data, err := Load(path); err != nil || data != nil {
		t.Fatalf("unexpected state: %q %v", data, err)
	}
}
