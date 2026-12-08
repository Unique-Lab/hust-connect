// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package mobile

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type testVPNPlatform struct {
	fd  int
	mtu int32

	address, dns, routes string
	protectCalls         chan int32
	onEstablish          func()
}

func (p *testVPNPlatform) EstablishTUN(address, dns, routes string, mtu int32) (int32, error) {
	p.address, p.dns, p.routes, p.mtu = address, dns, routes, mtu
	if p.onEstablish != nil {
		p.onEstablish()
	}
	return int32(p.fd), nil
}

func (p *testVPNPlatform) ProtectSocket(fd int32) bool {
	p.protectCalls <- fd
	return false
}

func TestTUNDeviceClosesPendingRead(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])

	platform := &testVPNPlatform{fd: fds[0]}
	campus := []netip.Prefix{netip.MustParsePrefix("202.114.0.0/16")}
	local := []netip.Prefix{netip.MustParsePrefix("198.19.254.0/24")}
	device, opts, err := openTUN(t.Context(), platform, campus, local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })

	address := netip.MustParsePrefix(platform.address)
	routes := strings.Fields(platform.routes)
	if platform.mtu != tunMTU || platform.dns != opts.DNS.String() || address.Overlaps(local[0]) ||
		!address.Contains(opts.DNS) || routes[0] != campus[0].String() ||
		routes[1] != opts.DomainPrefix.String() || routes[2] != opts.DNS.String()+"/32" {
		t.Fatalf("incorrect Android TUN config: %+v, %+v", platform, opts)
	}
	if _, err := unix.Write(fds[1], []byte("packet")); err != nil {
		t.Fatal(err)
	}
	var packet [6]byte
	if n, err := device.ReadPacket(packet[:]); err != nil || n != len(packet) || string(packet[:]) != "packet" {
		t.Fatalf("packet read = %d, %v, %q", n, err, packet)
	}

	readDone := make(chan error, 1)
	go func() {
		_, err := device.ReadPacket(packet[:])
		readDone <- err
	}()
	select {
	case err := <-readDone:
		t.Fatalf("empty nonblocking TUN returned before Close: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("pending read after Close = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not wake pending TUN read")
	}
}

func TestTUNClosesDescriptorWhenCanceledDuringEstablish(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	device, _, err := openTUN(ctx, &testVPNPlatform{fd: fds[0], onEstablish: cancel}, nil, nil)
	if device != nil {
		_ = device.Close()
		t.Fatal("establishment returned a device after cancellation")
	}
	if err != context.Canceled {
		t.Fatalf("establishment after cancellation returned %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("descriptor was not closed: %v", err)
	}
}

func TestUnderlayRejectsUnprotectedDNSAndConnections(t *testing.T) {
	platform := &testVPNPlatform{protectCalls: make(chan int32, 8)}
	dialer := protectedDialer(platform, netip.MustParseAddrPort("127.0.0.1:5533"))
	for _, network := range []string{"tcp4", "udp4"} {
		if conn, err := dialer.DialContext(t.Context(), network, "127.0.0.1:443"); !errors.Is(err, errProtect) {
			if conn != nil {
				conn.Close()
			}
			t.Fatalf("%s dial = %v", network, err)
		}
	}
	if _, err := dialer.Resolver.LookupIP(t.Context(), "ip4", "test.invalid."); err == nil {
		t.Fatalf("DNS lookup = %v", err)
	}
	if len(platform.protectCalls) < 3 {
		t.Fatalf("only %d sockets passed through protect", len(platform.protectCalls))
	}
}
