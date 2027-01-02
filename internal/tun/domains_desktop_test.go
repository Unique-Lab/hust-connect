//go:build (linux && !android) || windows

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/netstack"
)

func TestPersistentDomainReservations(t *testing.T) {
	opts := Options{DomainStateDir: t.TempDir(), DomainPrefix: netip.MustParsePrefix("198.19.224.0/20")}
	start := func() (*tunDNS, func()) {
		t.Helper()
		d := newTUNDNS(opts.DomainPrefix, nil)
		closeStore, err := d.configureDomains(opts)
		if err != nil {
			t.Fatal(err)
		}
		return d, closeStore
	}
	d, stop := start()
	old := d.domainIP("old.example")
	if !old.IsValid() {
		t.Fatal("missing first reservation")
	}
	if done, err := newTUNDNS(opts.DomainPrefix, nil).configureDomains(opts); err == nil {
		done()
		t.Error("second writer admitted")
	}
	stop()
	d, stop = start()

	if ip := d.domainIP("new.example"); !ip.IsValid() || ip == old {
		t.Errorf("old address reused: %v -> %v", old, ip)
	}
	if addr, synthetic := d.flowHost(old); !synthetic || addr != "" {
		t.Errorf("unknown stale address resolved to %q", addr)
	}
	if ip := d.domainIP("old.example"); ip != old {
		t.Errorf("lost original slot: %v -> %v", old, ip)
	}
	if addr, _ := d.flowHost(old); addr != "old.example" {
		t.Errorf("original mapping not activated: %q", addr)
	}
	stop()
	files, err := os.ReadDir(opts.DomainStateDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("state: %v %v", files, err)
	}
	data, err := os.ReadFile(filepath.Join(opts.DomainStateDir, files[0].Name()))
	if err != nil || bytes.Contains(data, []byte("example")) {
		t.Fatalf("state exposed a name or unreadable: %v", err)
	}
}

func TestDomainCapacity(t *testing.T) {
	var warnings []error
	opts := Options{DomainStateDir: t.TempDir(), DomainPrefix: netip.MustParsePrefix("198.19.224.0/20"), OnDomainError: func(err error) { warnings = append(warnings, err) }}
	d := newTUNDNS(opts.DomainPrefix, nil)
	stop, err := d.configureDomains(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for i := 1; i <= 4094; i++ {
		if ip := d.domainIP(fmt.Sprintf("%d.example", i)); !ip.IsValid() {
			t.Fatalf("failed at %d", i)
		}
	}
	for _, name := range []string{"4095.example", "4096.example"} {
		if d.domainIP(name).IsValid() {
			t.Fatal("allocated beyond capacity")
		}
	}
	if len(warnings) != 1 || !errors.Is(warnings[0], ErrDomainCapacity) {
		t.Fatalf("warnings = %v", warnings)
	}
	if !d.domainIP("1.example").IsValid() {
		t.Fatal("existing mapping lost")
	}
}

type badStoreDevice struct{ PacketDevice }

func (badStoreDevice) MTU() uint32  { return 1500 }
func (badStoreDevice) Close() error { return errors.New("device cleanup") }

func TestDomainStoreCorruptionClosesDevice(t *testing.T) {
	opts := Options{DomainStateDir: t.TempDir(), DomainPrefix: netip.MustParsePrefix("198.19.224.0/20"), DNS: netip.MustParseAddr("192.0.2.53")}
	d := newTUNDNS(opts.DomainPrefix, nil)
	stop, err := d.configureDomains(opts)
	if err != nil {
		t.Fatal(err)
	}
	d.domainIP("old.example")
	stop()
	files, err := os.ReadDir(opts.DomainStateDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("state: %v %v", files, err)
	}
	path := filepath.Join(opts.DomainStateDir, files[0].Name())
	if err := os.Truncate(path, 3); err != nil {
		t.Fatal(err)
	}
	err = Run(t.Context(), badStoreDevice{}, opts, func() { t.Fatal("corrupt state accepted") }, 0, nil, nil, nil)
	var cleanup *netstack.TUNCloseError
	if !errors.As(err, &cleanup) || !errors.Is(err, errInvalidStore) {
		t.Fatalf("startup failure: %v", err)
	}
}

func TestDomainProcessExit(t *testing.T) {
	const dirEnv = "HC_TEST_DOMAIN_STORE"
	prefix := netip.MustParsePrefix("198.19.224.0/20")
	d := newTUNDNS(prefix, nil)
	if dir := os.Getenv(dirEnv); dir != "" {
		if _, err := d.configureDomains(Options{DomainStateDir: dir}); err != nil {
			t.Fatal(err)
		}
		if d.domainIP("first.example") != prefix.Addr().Next() {
			t.Fatal("unexpected first slot")
		}
		// Simulate loss of the process without a graceful detach.
		os.Exit(0)
	}
	opts := Options{DomainStateDir: t.TempDir()}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDomainProcessExit$")
	cmd.Env = append(os.Environ(), dirEnv+"="+opts.DomainStateDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
	stop, err := d.configureDomains(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if got := d.domainIP("second.example"); got != prefix.Addr().Next().Next() {
		t.Fatalf("lost child reservation: %v", got)
	}
}

func TestDomainWriteFailureNeverPublishes(t *testing.T) {
	opts := Options{DomainStateDir: t.TempDir()}
	calls := 0
	opts.OnDomainError = func(err error) { calls++ }
	d := newTUNDNS(netip.MustParsePrefix("198.19.224.0/20"), nil)
	stop, err := d.configureDomains(opts)
	if err != nil {
		t.Fatal(err)
	}
	old := d.domainIP("old.example")
	stop()
	for _, host := range []string{"other.example", "retry.example"} {
		if ip := d.domainIP(host); ip.IsValid() {
			t.Fatalf("uncommitted slot %v", ip)
		}
	}
	if calls != 1 || d.domainIP("old.example") != old {
		t.Fatalf("failed reservations: warnings=%d", calls)
	}
}
