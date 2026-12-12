// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func snapshotWinINET(t winOptions) value {
	data, _ := json.Marshal(t)
	return value{true, string(data)}
}

type rasWinINET struct {
	fakeBackend
	active        bool
	connectOnRead bool
	policyErr     error
}

func (b *rasWinINET) checkRAS() error {
	if b.active {
		return ErrUnavailable
	}
	return nil
}
func (b *rasWinINET) checkPolicy() error { return b.policyErr }
func (b *rasWinINET) readLAN() (value, error) {
	if b.connectOnRead {
		b.active = true
	}
	return b.values[windowsKey], nil
}
func (b *rasWinINET) writeLAN(v value) error {
	b.writes = append(b.writes, windowsKey)
	b.values[windowsKey] = v
	return nil
}

func newWinINETTransaction(t *testing.T, before value) (*Transaction, *rasWinINET) {
	t.Helper()
	b := &rasWinINET{fakeBackend: fakeBackend{values: map[string]value{windowsKey: before}}}
	return &Transaction{backend: windowsBackend{b}, path: filepath.Join(t.TempDir(), "proxy.json"), unlock: func() {}}, b
}

func TestWinINETRestoreLANAfterRASConnects(t *testing.T) {
	before := snapshotWinINET(winOptions{Flags: 1})
	txn, b := newWinINETTransaction(t, before)
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	if err := txn.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	b.active = true
	if err := txn.Check(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missed RAS change: %v", err)
	}
	b.policyErr = ErrConflict
	if err := txn.Rollback(); !errors.Is(err, ErrConflict) {
		t.Fatalf("managed LAN restored: %v", err)
	}
	b.policyErr = nil
	if err := txn.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := txn.Apply(t.Context(), endpoint); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("apply while RAS active returned %v", err)
	}
	if b.values[windowsKey] != before || len(b.writes) != 2 {
		t.Fatal("expected exactly one LAN apply and restore")
	}
}

func TestWinINETApplyAndRestoreExistingManualProxy(t *testing.T) {
	outside := snapshotWinINET(winOptions{Flags: 3, Server: "proxy.example.test:7890", Bypass: "localhost"})
	txn, backend := newWinINETTransaction(t, outside)
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	if err := txn.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	if got, want := backend.values[windowsKey], txn.backend.Plan("127.0.0.1", "1081")[0].After; got != want {
		t.Fatalf("applied proxy = %+v, want %+v", got, want)
	}
	if err := txn.Close(); err != nil {
		t.Fatal(err)
	}
	if got := backend.values[windowsKey]; got != outside {
		t.Fatalf("restored proxy = %+v, want %+v", got, outside)
	}
}

func TestWinINETRecoveryPreservesAndRetiresOutsideProxy(t *testing.T) {
	txn, backend := newWinINETTransaction(t, snapshotWinINET(winOptions{Flags: 1}))
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	if err := txn.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	outside := snapshotWinINET(winOptions{Flags: 3, Server: "127.0.0.1:7890", Bypass: "localhost"})
	backend.values[windowsKey] = outside
	startup := &Transaction{unlock: func() {}, backend: txn.backend, path: txn.path}
	if err := startup.restoreJournal(t.Context(), true); err != nil {
		t.Fatalf("startup recovery failed: %v", err)
	}
	if _, err := os.Stat(txn.path); err != nil {
		t.Fatalf("startup recovery lost evidence of the outside takeover: %v", err)
	}
	retry := &Transaction{unlock: func() {}, backend: txn.backend, path: txn.path}
	if err := retry.Rollback(); err != nil {
		t.Fatalf("outside proxy should supersede the journal: %v", err)
	}
	if _, err := os.Stat(txn.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale recovery record remains after outside takeover: %v", err)
	}
	if err := retry.Apply(t.Context(), endpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("retry did not preserve active outside proxy: %v", err)
	}
	if len(backend.writes) != 1 || backend.values[windowsKey] != outside {
		t.Fatal("recovery or retry overwrote the outside proxy")
	}
}

func TestWinINETRecoveryBlocksAmbiguousOrStillOwnedEndpoints(t *testing.T) {
	for _, test := range []struct {
		name string
		now  winOptions
	}{
		{"mixed", winOptions{Flags: 3, Server: "http=127.0.0.1:7890;https=127.0.0.1:1081"}},
		{"loopback alias", winOptions{Flags: 3, Server: "localhost:1081"}},
		{"IPv4 mapped", winOptions{Flags: 3, Server: "[::ffff:127.0.0.1]:1081"}},
		{"PAC", winOptions{Flags: 5, AutoURL: "configured PAC"}},
		{"auto detection", winOptions{Flags: 9}},
		{"modified bypass", winOptions{Flags: 3, Server: "http=127.0.0.1:1081;https=127.0.0.1:1081", Bypass: "localhost"}},
		{"opaque host", winOptions{Flags: 3, Server: "proxy.example.test:7890"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			txn, backend := newWinINETTransaction(t, snapshotWinINET(winOptions{Flags: 1}))
			if err := txn.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
				t.Fatal(err)
			}
			outside := snapshotWinINET(test.now)
			backend.values[windowsKey] = outside
			if err := txn.Rollback(); !errors.Is(err, ErrConflict) {
				t.Fatalf("unsafe recovery retired record: %v", err)
			}
			if _, err := os.Stat(txn.path); err != nil || len(backend.writes) != 1 || backend.values[windowsKey] != outside {
				t.Fatal("unresolved recovery changed or lost the previous state")
			}
		})
	}
}

func TestWinINETRASConnectsDuringApply(t *testing.T) {
	txn, b := newWinINETTransaction(t, snapshotWinINET(winOptions{Flags: 1}))
	b.connectOnRead = true
	err := txn.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081"))
	if !errors.Is(err, ErrUnavailable) || len(b.writes) != 0 {
		t.Fatalf("RAS changed during setup: writes=%v err=%v", b.writes, err)
	}
}
