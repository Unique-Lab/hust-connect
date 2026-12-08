// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !android

package platform

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"golang.org/x/sys/unix"
)

func TestLargeHelperConfiguration(t *testing.T) {
	cfg := tunnelConfig{
		Prefixes: make([]netip.Prefix, 6000),
		Domains:  make([]string, 600),
	}
	for i := range cfg.Prefixes {
		ip := netip.AddrFrom4([4]byte{10, 20, byte(i >> 8), byte(i)})
		cfg.Prefixes[i] = netip.PrefixFrom(ip, 32)
	}
	for i := range cfg.Domains {
		cfg.Domains[i] = fmt.Sprintf("resource%d.example.org", i)
	}
	payload, err := cfg.encode()
	if err != nil || len(payload) <= 64<<10 {
		t.Fatalf("large configuration encoded to %d bytes: %v", len(payload), err)
	}
	decoded, err := readConfig(iotest.HalfReader(bytes.NewReader(payload)))
	if err != nil || !slices.Equal(decoded.Prefixes, cfg.Prefixes) || !slices.Equal(decoded.Domains, cfg.Domains) {
		t.Fatalf("large configuration decoded to %d routes and %d domains: %v", len(decoded.Prefixes), len(decoded.Domains), err)
	}
	oversize := binary.BigEndian.AppendUint32(nil, maxConfigSize+1)
	if _, err := readConfig(bytes.NewReader(oversize)); err == nil {
		t.Fatal("accepted an oversized length without a payload")
	}
	if _, err := readConfig(bytes.NewReader(payload[:len(payload)-1])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated payload returned %v", err)
	}
}

func TestSplitDNSSuffixesKeepCoverage(t *testing.T) {
	input := []string{"svc.lab.hust.edu.cn", "lab.hust.edu.cn", "hust.edu.cn", "not-hust.edu.cn", "hust.edu.cn", "hust.edu.cn.example"}
	want := []string{"hust.edu.cn", "hust.edu.cn.example", "not-hust.edu.cn"}
	if got := splitDNSSuffixes(input); !slices.Equal(got, want) {
		t.Fatalf("split DNS suffixes = %v, want %v", got, want)
	}
}

func TestSplitDNSUsesUplink(t *testing.T) {
	if !usesResolvedStub("# systemd-resolved\nnameserver 127.0.0.53\nsearch lan\n") ||
		usesResolvedStub("nameserver 127.0.0.53\nnameserver 192.0.2.1\n") || usesResolvedStub("") {
		t.Fatal("unexpected systemd-resolved stub detection")
	}
	for _, tc := range []struct{ output, want string }{
		{"Link 2 (wlan0): 192.0.2.1", "192.0.2.1:53"},
		{"Link 2 (wlan0): 127.0.0.53 fe80::1", "[fe80::1%wlan0]:53"},
		{"Link 2 (wlan0): 127.0.0.53", "invalid AddrPort"},
	} {
		if addr := parseLinkDNS(tc.output, "wlan0"); addr.String() != tc.want {
			t.Errorf("parseLinkDNS(%q) = %s, want %s", tc.output, addr, tc.want)
		}
	}
}

func TestHelperConfigAndCommands(t *testing.T) {
	cfg := tunnelConfig{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.4/30")},
		Domains:  []string{"hust.edu.cn", "library.example"},
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []tunnelConfig{
		{Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, Domains: cfg.Domains},
		{Prefixes: []netip.Prefix{domainPrefix}, Domains: cfg.Domains},
		{Prefixes: cfg.Prefixes, Domains: []string{"."}},
		{Prefixes: cfg.Prefixes, Domains: []string{"--invalid.example"}},
		{Prefixes: cfg.Prefixes, Domains: []string{"hust.edu.cn\nroute add default"}},
	} {
		if err := bad.validate(); err == nil {
			t.Errorf("accepted invalid helper input %+v", bad)
		}
	}

	dir := t.TempDir()
	trace := filepath.Join(dir, "calls")
	tool := filepath.Join(dir, "fake")
	if err := os.WriteFile(tool, []byte(`#!/bin/sh
printf '%s\n' "$*" >> "${0%/*}/calls"
if [ "$1" = "-4" ]; then
	cat >> "${0%/*}/calls"
fi
`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := setupRoutes(t.Context(), tool, cfg.Prefixes); err != nil {
		t.Fatal(err)
	}
	if err := setupDNS(t.Context(), tool, cfg.Domains); err != nil {
		t.Fatal(err)
	}
	output, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	const expected = `-4 -batch -
link set dev husttun0 mtu 1400 up
address add 198.19.255.253/30 dev husttun0
route add 198.19.224.0/20 dev husttun0
route add 192.0.2.4/30 dev husttun0 metric 5
default-route husttun0 no
dnssec husttun0 no
dnsovertls husttun0 no
dns husttun0 198.19.255.254
domain husttun0 ~hust.edu.cn ~library.example
`
	if string(output) != expected {
		t.Fatalf("unexpected host configuration commands:\n%s", output)
	}
}

func TestConflictingReservedRoute(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "fake-ip")
	if err := os.WriteFile(tool, []byte(`#!/bin/sh
echo '[{"dst":"default","dev":"eth0"},{"dst":"198.18.0.0/15","dev":"another-tun"}]'
`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := checkReservedRoutes(t.Context(), tool); err == nil || !strings.Contains(err.Error(), "another-tun") {
		t.Fatalf("conflicting TUN route was accepted: %v", err)
	}
}

func TestHelperTransfersDescriptor(t *testing.T) {
	sockets, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if errors.Is(err, unix.EPERM) {
		t.Skip("sandbox blocks Unix sockets")
	}
	if err != nil {
		t.Fatal(err)
	}
	var peers [2]*net.UnixConn
	for i, fd := range sockets {
		file := os.NewFile(uintptr(fd), "test-socket")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if errors.Is(err, unix.EPERM) {
			t.Skip("sandbox blocks Unix socket options")
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		peers[i] = conn.(*net.UnixConn)
	}
	if err := checkPeer(peers[0], uint32(os.Getuid())); errors.Is(err, unix.EPERM) {
		t.Skip("sandbox blocks Unix socket peer credentials")
	} else if err != nil {
		t.Fatal(err)
	}
	if err := checkPeer(peers[0], uint32(os.Getuid())^1); err == nil {
		t.Fatal("accepted the wrong helper UID")
	}
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, _, err := peers[1].WriteMsgUnix([]byte{1}, unix.UnixRights(int(file.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	fd, err := receiveDevice(peers[0])
	if err != nil {
		t.Fatal(err)
	}
	receivedFile := os.NewFile(uintptr(fd), "test-transferred-device")
	defer receivedFile.Close()
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("received descriptor is not close-on-exec: flags %d, %v", flags, err)
	}
	process := &helperProcess{done: make(chan struct{})}
	controlResult := make(chan error, 1)
	go func() {
		var message [1]byte
		_, err := peers[1].Read(message[:])
		controlResult <- err
		close(process.done)
	}()
	device := &packetDevice{file: receivedFile, conn: peers[0], process: process}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-controlResult; !errors.Is(err, io.EOF) {
		t.Fatalf("helper control socket returned %v, want EOF", err)
	}
	if err := device.Close(); err != nil {
		t.Fatalf("closing a second time: %v", err)
	}
}

func TestCheckHelperProtocol(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		wantErr      bool
	}{
		{"matching", "echo " + HelperProtocolVersion, false},
		{"mismatch", "echo incompatible", true},
		{"legacy helper", "exit 1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "hust-connect-tun")
			if err := os.WriteFile(path, []byte("#!/bin/sh\n"+tc.script+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			err := checkHelperProtocol(t.Context(), path)
			if (err != nil) != tc.wantErr || err != nil && !strings.Contains(err.Error(), "same release") {
				t.Fatalf("checkHelperProtocol: %v, want error %t", err, tc.wantErr)
			}
		})
	}
}
