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
	"slices"
	"strconv"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/state"
)

var (
	ErrUnavailable = errors.New("system proxy is unavailable on this desktop")
	ErrActive      = errors.New("another hust-connect process owns the system proxy")
	ErrConflict    = errors.New("system proxy settings changed outside hust-connect")
	// ErrRecoveryBlocked means an interrupted transaction might still affect
	// system traffic. Do not launch browser login through an unknown proxy.
	ErrRecoveryBlocked = errors.New("previous system proxy settings could not be safely recovered")
)

type value struct {
	Present bool
	Text    string
}

type change struct {
	Key           string
	Before, After value
}

func set(key, text string) change {
	return change{Key: key, After: value{Present: true, Text: text}}
}

type backend interface {
	ID() string
	Read(context.Context, string) (value, error)
	// Write checks Before again as close to the write as the OS permits.
	Write(ctx context.Context, entry change, installing bool) error
	Plan(host, port string) []change
	Notify(context.Context) error
}

// Only a backend that can prove the entire snapshot was replaced may
// retire it, and it must protect the replacement on the next Apply.
type takeoverPolicy interface {
	superseded(current, installed value) bool
	allowRetry(current, desired value) bool
}

type journal struct {
	Backend string
	Changes []change
}

// Transaction holds exclusive ownership across authentication and proxy cleanup.
type Transaction struct {
	backend          backend
	path             string
	unlock           func()
	externalTakeover takeoverPolicy
	expected         []change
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
	paths, err := proxyPaths()
	if err != nil {
		return nil, err
	}
	t, err := paths.prepare(ctx, false)
	if err != nil {
		return nil, err
	}
	// Pin the primary service before login only for a new transaction.
	if b, ok := t.backend.(interface{ selectService() error }); ok {
		if err := b.selectService(); err != nil {
			t.unlock()
			return nil, err
		}
	}
	return t, nil
}

// Keep the lock in the proxy configuration scope, independent of the
// session directory. A legacy journal is only replayed under both locks.
type journalPaths struct {
	current, legacy string
}

func proxyPaths() (journalPaths, error) {
	dir, err := proxyConfigDir()
	if err != nil {
		return journalPaths{}, fmt.Errorf("%w: %w", ErrRecoveryBlocked, err)
	}
	session, err := state.DefaultPath()
	if err != nil {
		return journalPaths{}, fmt.Errorf("%w: %w", ErrRecoveryBlocked, err)
	}
	const name = "system-proxy.json"
	return journalPaths{
		current: filepath.Join(dir, "hust-connect", name),
		legacy:  filepath.Join(filepath.Dir(session), name),
	}, nil
}

func journalPossible(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func (p journalPaths) possible() bool {
	return journalPossible(p.current) || journalPossible(p.legacy) || machineClaimPending()
}

func (paths journalPaths) prepare(ctx context.Context, keepSupersededJournal bool) (*Transaction, error) {
	var t *Transaction
	b, err := platformBackend()
	if err == nil {
		t, err = paths.claim(ctx, b, keepSupersededJournal)
	}
	if err != nil && paths.possible() {
		err = fmt.Errorf("%w: %w", ErrRecoveryBlocked, err)
	}
	return t, err
}

func lock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := state.TryLock(f); err != nil {
		f.Close()
		if errors.Is(err, state.ErrLockBusy) {
			return nil, ErrActive
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (p journalPaths) claim(ctx context.Context, b backend, keep bool) (*Transaction, error) {
	if err := os.MkdirAll(filepath.Dir(p.current), 0700); err != nil {
		return nil, err
	}
	unlock, err := lock(p.current + ".lock")
	if err != nil {
		return nil, err
	}
	t := &Transaction{backend: b, path: p.current, unlock: unlock}
	if err = claimMachine(t); err == nil {
		err = p.checkLegacy(t)
	}
	if err == nil {
		err = t.restoreJournal(ctx, keep)
	}
	if err != nil {
		t.unlock()
		return nil, err
	}
	t.path = p.current
	return t, nil
}

func (p journalPaths) checkLegacy(t *Transaction) error {
	if p.legacy == p.current {
		return nil
	}
	// Older clients lock only the legacy path, even on first use.
	if err := os.MkdirAll(filepath.Dir(p.legacy), 0700); err != nil {
		return err
	}
	// The two directories can be aliases (including case on Windows).
	current, err := os.Stat(filepath.Dir(p.current))
	if err != nil {
		return err
	}
	legacy, err := os.Stat(filepath.Dir(p.legacy))
	if err != nil || os.SameFile(current, legacy) {
		return err
	}
	release, err := lock(p.legacy + ".lock")
	if err != nil {
		return err
	}
	previous := t.unlock
	t.unlock = func() { release(); previous() }
	if journalPossible(p.legacy) {
		// There is no trustworthy ordering between independent records.
		if journalPossible(p.current) {
			return fmt.Errorf("%w: multiple system proxy recovery journals", ErrConflict)
		}
		t.path = p.legacy
	}
	return nil
}

func Recover(ctx context.Context) error {
	return recoverProxy(ctx, false)
}

// RecoverOnStartup restores stale settings while retaining evidence of an
// external takeover for the next automatic proxy setup.
func RecoverOnStartup(ctx context.Context) error {
	return recoverProxy(ctx, true)
}

func recoverProxy(ctx context.Context, keepSupersededJournal bool) error {
	paths, err := proxyPaths()
	if err != nil {
		return err
	}
	if !paths.possible() {
		return nil
	}
	t, err := paths.prepare(ctx, keepSupersededJournal)
	if err != nil {
		return err
	}
	t.unlock()
	return nil
}

func (t *Transaction) Apply(ctx context.Context, endpoint netip.AddrPort) error {
	if t.unlock == nil {
		return os.ErrClosed
	}
	if err := t.checkService(ctx); err != nil {
		return err
	}
	plan := t.backend.Plan(endpoint.Addr().String(), strconv.Itoa(int(endpoint.Port())))
	for i, entry := range plan {
		before, err := t.backend.Read(ctx, entry.Key)
		if err != nil {
			return fmt.Errorf("read system proxy setting %s: %w", entry.Key, err)
		}
		if t.externalTakeover != nil && !t.externalTakeover.allowRetry(before, entry.After) {
			return ErrConflict
		}
		plan[i].Before = before
	}
	record := journal{Backend: t.backend.ID(), Changes: plan}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err := state.Save(t.path, data); err != nil {
		return fmt.Errorf("save system proxy recovery journal: %w", err)
	}
	if err := commit(ctx, t.backend, plan, true); err != nil {
		return err
	}
	t.expected = plan
	return nil
}

// Close restores previous settings with a fresh context, then releases ownership.
func (t *Transaction) Close() error {
	if t.unlock == nil {
		return nil
	}
	err := t.Rollback()
	t.unlock()
	t.unlock = nil
	return err
}

// Rollback undoes a partial apply without releasing the transaction lock.
// No writes are made when another application has clearly taken over.
func (t *Transaction) Rollback() error {
	if t.unlock == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t.expected = nil
	return t.restoreJournal(ctx, false)
}

func (t *Transaction) restoreJournal(ctx context.Context, keepSupersededJournal bool) error {
	data, err := state.Load(t.path)
	if err != nil || data == nil {
		return err
	}
	var record journal
	if err := json.Unmarshal(data, &record); err != nil || record.Backend == "" || len(record.Changes) == 0 {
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
			owned = append(owned, change{Key: entry.Key, Before: entry.After, After: entry.Before})
		default:
			if preserveExternalChange(b, entry.Key) {
				continue
			}
			// A single independently replaced snapshot (WinINet) can be
			// retired, but never consider a partially owned group superseded.
			if rules, ok := b.(takeoverPolicy); ok && len(record.Changes) == 1 && rules.superseded(current, entry.After) {
				t.externalTakeover = rules
				if keepSupersededJournal {
					return nil
				}
				return os.Remove(t.path)
			}
			return ErrConflict
		}
	}
	slices.Reverse(owned)
	if err := commit(ctx, b, owned, false); err != nil {
		return err
	}
	return os.Remove(t.path)
}

func commit(ctx context.Context, b backend, changes []change, installing bool) error {
	for _, entry := range changes {
		if entry.Before == entry.After {
			continue
		}
		if err := b.Write(ctx, entry, installing); err != nil {
			return fmt.Errorf("write system proxy setting %s: %w", entry.Key, err)
		}
		if err := verify(ctx, b, entry.Key, entry.After); err != nil {
			return err
		}
	}
	return b.Notify(ctx)
}

func verify(ctx context.Context, b backend, key string, want value) error {
	current, err := b.Read(ctx, key)
	if err != nil {
		return fmt.Errorf("verify system proxy setting %s: %w", key, err)
	}
	if current != want {
		return fmt.Errorf("%w: %s", ErrConflict, key)
	}
	return nil
}

func (t *Transaction) checkService(ctx context.Context) error {
	if b, ok := t.backend.(interface{ checkActiveService(context.Context) error }); ok {
		return b.checkActiveService(ctx)
	}
	return ctx.Err()
}

func preserveExternalChange(b backend, key string) bool {
	rules, ok := b.(interface{ preserveExternalChange(string) bool })
	return ok && rules.preserveExternalChange(key)
}

// Check is read-only. A change in ownership must never trigger a new Apply.
func (t *Transaction) Check(ctx context.Context) error {
	if len(t.expected) == 0 {
		return os.ErrClosed
	}
	if err := t.checkService(ctx); err != nil {
		return err
	}
	for _, entry := range t.expected {
		if preserveExternalChange(t.backend, entry.Key) {
			continue
		}
		if err := verify(ctx, t.backend, entry.Key, entry.After); err != nil {
			return err
		}
	}
	return nil
}
