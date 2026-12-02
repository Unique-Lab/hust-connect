// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/HIkaede/hust-connect/internal/state"
)

var (
	ErrUnavailable = errors.New("system proxy is unavailable on this desktop")
	ErrActive      = errors.New("another hust-connect process owns the system proxy")
	ErrConflict    = errors.New("system proxy settings changed outside hust-connect")
)

type value struct {
	Present bool
	Text    string
}

type setting struct {
	Key   string
	Value value
}

type backend interface {
	ID() string
	Read(context.Context, string) (value, error)
	Write(context.Context, string, value) error
	Plan(host, port string) []setting
	Notify(context.Context) error
}

type change struct {
	Key    string
	Before value
	After  value
}

type journal struct {
	Backend string
	Changes []change
}

// Transaction holds exclusive ownership across authentication and proxy cleanup.
type Transaction struct {
	backend backend
	path    string
	unlock  func()
}

func journalPath() (string, error) {
	session, err := state.DefaultPath()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(session), "system-proxy.json"), nil
}

// ValidateEndpoint restricts automatic proxy settings to loopback TCP endpoints.
func ValidateEndpoint(addr string) (netip.AddrPort, error) {
	endpoint, err := netip.ParseAddrPort(addr)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("system proxy requires a numeric loopback address and nonzero port: %q", addr)
	}
	return endpoint, nil
}

// Prepare claims the per-user proxy and restores an interrupted transaction
// before a browser can start authentication through stale settings.
func Prepare(ctx context.Context) (*Transaction, error) {
	path, err := journalPath()
	if err != nil {
		return nil, err
	}
	b, err := platformBackend()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	unlock, err := lock(path + ".lock")
	if err != nil {
		return nil, err
	}
	t := &Transaction{backend: b, path: path, unlock: unlock}
	if err := t.restore(ctx); err != nil {
		unlock()
		return nil, err
	}
	return t, nil
}

func Recover(ctx context.Context) error {
	path, err := journalPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	t, err := Prepare(ctx)
	if err != nil {
		return err
	}
	t.unlock()
	return nil
}

func (t *Transaction) Apply(ctx context.Context, endpoint netip.AddrPort) error {
	if b, ok := t.backend.(interface{ ValidateApply(context.Context) error }); ok {
		if err := b.ValidateApply(ctx); err != nil {
			return err
		}
	}
	record := journal{Backend: t.backend.ID()}
	for _, desired := range t.backend.Plan(endpoint.Addr().String(), strconv.Itoa(int(endpoint.Port()))) {
		before, err := t.backend.Read(ctx, desired.Key)
		if err != nil {
			return fmt.Errorf("read system proxy setting %s: %w", desired.Key, err)
		}
		record.Changes = append(record.Changes, change{Key: desired.Key, Before: before, After: desired.Value})
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := state.Save(t.path, data); err != nil {
		return fmt.Errorf("save system proxy recovery journal: %w", err)
	}
	for _, entry := range record.Changes {
		if entry.Before == entry.After {
			continue
		}
		if err := replace(ctx, t.backend, entry.Key, entry.Before, entry.After); err != nil {
			return err
		}
	}
	return t.backend.Notify(ctx)
}

// Close restores previous settings with a fresh context, then releases ownership.
func (t *Transaction) Close() error {
	if t.unlock == nil {
		return nil
	}
	unlock := t.unlock
	t.unlock = nil
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return t.restore(ctx)
}

func (t *Transaction) restore(ctx context.Context) error {
	data, err := state.Load(t.path)
	if err != nil || data == nil {
		return err
	}
	var record journal
	if err := json.Unmarshal(data, &record); err != nil || len(record.Changes) == 0 {
		return fmt.Errorf("%w: recovery journal cannot be used in this desktop session", ErrConflict)
	}
	b := t.backend
	if record.Backend != b.ID() {
		if source, ok := b.(interface{ recoveryBackend(string) backend }); ok {
			b = source.recoveryBackend(record.Backend)
		}
		if b == nil || record.Backend != b.ID() {
			return fmt.Errorf("%w: recovery journal cannot be used in this desktop session", ErrConflict)
		}
	}
	validKeys := make(map[string]bool)
	for _, entry := range b.Plan("127.0.0.1", "1081") {
		validKeys[entry.Key] = true
	}
	for _, entry := range record.Changes {
		if !validKeys[entry.Key] {
			return fmt.Errorf("%w: unexpected setting in recovery journal", ErrConflict)
		}
		delete(validKeys, entry.Key)
	}
	if len(validKeys) != 0 {
		return fmt.Errorf("%w: incomplete recovery journal", ErrConflict)
	}
	// Inspect all settings before touching any. A changed related setting can
	// mean another application took control of the whole proxy configuration.
	var owned []change
	for _, entry := range record.Changes {
		current, err := b.Read(ctx, entry.Key)
		if err != nil {
			return fmt.Errorf("read system proxy recovery setting %s: %w", entry.Key, err)
		}
		switch current {
		case entry.Before:
		case entry.After:
			owned = append(owned, entry)
		default:
			if rules, ok := b.(interface{ preserveExternalChange(string) bool }); ok && rules.preserveExternalChange(entry.Key) {
				continue
			}
			return ErrConflict
		}
	}
	for i := len(owned) - 1; i >= 0; i-- {
		entry := owned[i]
		if err := replace(ctx, b, entry.Key, entry.After, entry.Before); err != nil {
			return err
		}
	}
	if err := b.Notify(ctx); err != nil {
		return err
	}
	return os.Remove(t.path)
}

func replace(ctx context.Context, b backend, key string, from, to value) error {
	if atomic, ok := b.(interface {
		CompareAndSwap(context.Context, string, value, value) error
	}); ok {
		if err := atomic.CompareAndSwap(ctx, key, from, to); err != nil {
			return fmt.Errorf("write system proxy setting %s: %w", key, err)
		}
	} else {
		current, err := b.Read(ctx, key)
		if err != nil {
			return fmt.Errorf("read system proxy setting %s: %w", key, err)
		}
		if current != from {
			return ErrConflict
		}
		if err := b.Write(ctx, key, to); err != nil {
			return fmt.Errorf("write system proxy setting %s: %w", key, err)
		}
	}
	current, err := b.Read(ctx, key)
	if err != nil {
		return fmt.Errorf("verify system proxy setting %s: %w", key, err)
	}
	if current != to {
		return fmt.Errorf("system proxy setting %s did not retain the expected value", key)
	}
	return nil
}
