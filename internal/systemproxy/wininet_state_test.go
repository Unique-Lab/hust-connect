// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func snapshotWinINET(t winOptions) value {
	data, _ := json.Marshal(t)
	return value{true, string(data)}
}

type fakeWinINET struct{ fakeBackend }

func (*fakeWinINET) ID() string { return "wininet-lan" }
func (*fakeWinINET) Plan(host, port string) []setting {
	address := net.JoinHostPort(host, port)
	return []setting{{"wininet-lan", snapshotWinINET(winOptions{Flags: 3, Server: "http=" + address + ";https=" + address})}}
}
func (*fakeWinINET) superseded(current, after value) bool { return winINETSuperseded(current, after) }
func (*fakeWinINET) validateSnapshot(current, desired value) error {
	return validateWinINETSnapshot(current, desired)
}

func TestWinINETApplyAndRestoreExistingManualProxy(t *testing.T) {
	outside := snapshotWinINET(winOptions{Flags: 3, Server: "proxy.example.test:7890", Bypass: "localhost"})
	backend := &fakeWinINET{fakeBackend{values: map[string]value{"wininet-lan": outside}}}
	txn := &Transaction{backend: backend, path: filepath.Join(t.TempDir(), "proxy.json"), unlock: func() {}}
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	if err := txn.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	if got, want := backend.values["wininet-lan"], backend.Plan("127.0.0.1", "1081")[0].Value; got != want {
		t.Fatalf("applied proxy = %+v, want %+v", got, want)
	}
	if err := txn.Close(); err != nil {
		t.Fatal(err)
	}
	if got := backend.values["wininet-lan"]; got != outside {
		t.Fatalf("restored proxy = %+v, want %+v", got, outside)
	}
}

func TestWinINETRecoveryPreservesAndRetiresOutsideProxy(t *testing.T) {
	backend := &fakeWinINET{fakeBackend{values: map[string]value{"wininet-lan": snapshotWinINET(winOptions{Flags: 1})}}}
	path := filepath.Join(t.TempDir(), "proxy.json")
	txn := &Transaction{backend: backend, path: path}
	endpoint := netip.MustParseAddrPort("127.0.0.1:1081")
	if err := txn.Apply(t.Context(), endpoint); err != nil {
		t.Fatal(err)
	}
	outside := snapshotWinINET(winOptions{Flags: 3, Server: "127.0.0.1:7890", Bypass: "localhost"})
	backend.values["wininet-lan"] = outside
	startup := &Transaction{backend: backend, path: path}
	if err := startup.restoreJournal(t.Context(), true); err != nil {
		t.Fatalf("startup recovery failed: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("startup recovery lost evidence of the outside takeover: %v", err)
	}
	retry := &Transaction{backend: backend, path: path}
	if err := retry.restore(t.Context()); err != nil {
		t.Fatalf("outside proxy should supersede the journal: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale recovery record remains after outside takeover: %v", err)
	}
	if err := retry.Apply(t.Context(), endpoint); !errors.Is(err, ErrConflict) {
		t.Fatalf("retry did not preserve active outside proxy: %v", err)
	}
	if len(backend.writes) != 1 || backend.values["wininet-lan"] != outside {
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
			backend := &fakeWinINET{fakeBackend{values: map[string]value{"wininet-lan": snapshotWinINET(winOptions{Flags: 1})}}}
			path := filepath.Join(t.TempDir(), "proxy.json")
			txn := &Transaction{backend: backend, path: path}
			if err := txn.Apply(t.Context(), netip.MustParseAddrPort("127.0.0.1:1081")); err != nil {
				t.Fatal(err)
			}
			outside := snapshotWinINET(test.now)
			backend.values["wininet-lan"] = outside
			if err := txn.restore(t.Context()); !errors.Is(err, ErrConflict) {
				t.Fatalf("unsafe recovery retired record: %v", err)
			}
			if _, err := os.Stat(path); err != nil || len(backend.writes) != 1 || backend.values["wininet-lan"] != outside {
				t.Fatal("unresolved recovery changed or lost the previous state")
			}
		})
	}
}
