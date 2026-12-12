// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !android

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTUNPreflightAndRecheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	tool := write("probe", `#!/bin/sh
cd "${0%/*}"
case "$*" in
 "-json -4 route show table all") cat routes ;;
 "-json -4 route show table main default") cat defaults ;;
 "dns eth0"|"dns wlan0") cat dns ;;
 *) echo "$*" >> unexpected; exit 1 ;;
esac
`)
	address := &net.IPNet{IP: net.IPv4(192, 0, 2, 5), Mask: net.CIDRMask(24, 32)}
	probe := networkProbe{ip: tool, resolved: tool, resolvConf: filepath.Join(dir, "stub"),
		addrs: func(*net.Interface) ([]net.Addr, error) { return []net.Addr{address}, nil },
		lookup: func(name string) (*net.Interface, error) {
			return &net.Interface{Name: name, Index: 2, HardwareAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}, Flags: net.FlagUp}, nil
		}}
	const route = `[{"dev":"eth0","gateway":"192.0.2.1","prefsrc":"192.0.2.5"}]`
	reset := func() {
		write("stub", "nameserver 127.0.0.53")
		write("defaults", route)
		write("dns", "Link 2 (eth0): 192.0.2.2")
		write("routes", "[]")
	}
	reset()
	p, err := probe.prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// An active attachment owns reserved routes. Only preflight checks for conflicts.
	write("routes", `[{"dev":"husttun0","dst":"198.19.224.0/20"}]`)
	if err := p.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := probe.prepare(t.Context()); !errors.Is(err, ErrTUNRouteConflict) || !strings.Contains(err.Error(), "session") {
		t.Fatalf("session conflict: %v", err)
	}
	write("routes", `[{"dst":"default","dev":"eth0"},{"dev":"secret","dst":"198.18.0.0/15"}]`)
	if err := checkReservedRoutes(t.Context(), tool); !errors.Is(err, ErrTUNRouteConflict) || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("missing route conflict detail: %v", err)
	}
	if _, err := probe.prepare(t.Context()); !errors.Is(err, ErrTUNRouteConflict) || !strings.Contains(err.Error(), "conflict") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("route conflict: %v", err)
	}
	for _, tc := range []struct{ name, file, value string }{
		{"wifi", "defaults", strings.ReplaceAll(route, "eth0", "wlan0")},
		{"gateway", "defaults", strings.ReplaceAll(route, ".1\"", ".3\"")},
		{"address", "defaults", strings.ReplaceAll(route, ".5\"", ".6\"")},
		{"offline", "defaults", "[]"},
		{"link down", "defaults", `[{"dev":"eth0","gateway":"192.0.2.1","prefsrc":"192.0.2.5","flags":["linkdown"]}]`},
		{"dhcp dns", "dns", "Link 2 (eth0): 192.0.2.3"},
		{"dns lost", "dns", ""},
		{"stub", "stub", "nameserver 192.0.2.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset()
			write(tc.file, tc.value)
			want := ErrTUNUplink
			if tc.file != "defaults" {
				want = ErrTUNDNS
			}
			if err := p.Check(t.Context()); !errors.Is(err, want) {
				t.Fatalf("want %v, got %v", want, err)
			}
		})
	}
	reset()
	write("defaults", `[{"dev":"eth0","gateway":"192.0.2.1"}]`)
	p, err = probe.prepare(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	address.IP = net.IPv4(192, 0, 2, 6)
	if err := p.Check(t.Context()); err == nil {
		t.Fatal("missed DHCP renewal without preferred route source")
	}
	if data, err := os.ReadFile(filepath.Join(dir, "unexpected")); !os.IsNotExist(err) {
		t.Fatalf("unexpected commands %q: %v", data, err)
	}
}

func TestTUNAuthorizationCanceled(t *testing.T) {
	err := exec.Command("sh", "-c", "exit 126").Run()
	if err := helperError(err, ""); !errors.Is(err, ErrTUNAuthorizationCanceled) || !strings.Contains(err.Error(), "canceled") || !strings.Contains(err.Error(), "reconnect") {
		t.Fatalf("authorization failure: %v", err)
	}
}

func TestTUNRejectedBeforeAuthorization(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Preflight(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled preflight: %v", err)
	}
	for _, domains := range [][]string{{"private_invalid.example"}, make([]string, maxLinkDNSDomains+1)} {
		if len(domains) > 1 {
			for i := range domains {
				domains[i] = fmt.Sprintf("domain%d.example", i)
			}
		}
		_, err := (Platform{}).Open(ctx, nil, domains)
		if !errors.Is(err, ErrTUNPolicy) || !strings.Contains(err.Error(), "manual proxy") || strings.Contains(err.Error(), "private_invalid") {
			t.Errorf("invalid policy: %v", err)
		}
	}
}

func TestUplinkIPv4Order(t *testing.T) {
	var addrs []net.Addr
	for _, cidr := range []string{"192.0.2.7/24", "fe80::1/64", "192.0.2.5/24"} {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		network.IP = ip
		addrs = append(addrs, network)
	}
	if got := ipv4Prefixes(addrs); got != "192.0.2.5/24,192.0.2.7/24" {
		t.Fatalf("uplink addresses: %q", got)
	}
}

func TestCanceledSetupWaitsForHelperRollback(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := helperProcess{done: make(chan struct{})}
	close(p.done)
	if err := p.setupFailure(ctx, net.ErrClosed); !errors.Is(err, context.Canceled) || errors.Is(err, ErrTUNCleanup) {
		t.Fatal(err)
	}
	p.err = errors.New("revert split DNS failed")
	err := p.setupFailure(ctx, net.ErrClosed)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrTUNCleanup) || !errors.Is(err, p.err) {
		t.Fatal(err)
	}
}
