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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
	"golang.org/x/sys/unix"
)

type testVPNPlatform struct {
	fd  int
	mtu int32

	address, dns, routes string
	protectCalls         chan int32
	onEstablish          func()
}

func (p *testVPNPlatform) LoginAuthorized() {}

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
	device, opts, err := openTUN(t.Context(), platform, campus, local, []string{"192.168.1.1", "8.8.8.8", "119.29.29.29"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = device.Close() })

	address := netip.MustParsePrefix(platform.address)
	routes := strings.Fields(platform.routes)
	want := []string{"223.5.5.5", "114.114.114.114", "8.8.8.8", "180.76.76.76", "208.67.222.222", "119.29.29.29"}
	if len(routes) != 3+len(want) || len(opts.FallbackDNS) != len(want) {
		t.Fatalf("fallback DNS = %v, routes = %v", opts.FallbackDNS, routes)
	}
	for i, server := range want {
		if opts.FallbackDNS[i].String() != server || routes[i+3] != server+"/32" {
			t.Fatalf("missing DNS listener or route for %s", server)
		}
	}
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
	device, _, err := openTUN(ctx, &testVPNPlatform{fd: fds[0], onEstablish: cancel}, nil, nil, nil)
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

func TestTUNReportsInvalidDescriptorCloseAfterCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// High positive descriptor outside the OS descriptor range; closing it
	// cannot affect a real descriptor.
	const invalidFD = 1 << 30
	device, _, err := openTUN(ctx, &testVPNPlatform{fd: invalidFD, onEstablish: cancel}, nil, nil, nil)
	if device != nil {
		_ = device.Close()
		t.Fatal("establishment returned a device after cancellation")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("establishment after cancellation returned %v", err)
	}
	var closeErr *core.TUNCloseError
	if !errors.As(err, &closeErr) {
		t.Fatalf("establishment did not report TUN close error: %v", err)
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

func TestFallbackDNSFiltersAndRebuilds(t *testing.T) {
	campus := []netip.Prefix{netip.MustParsePrefix("202.114.0.0/16")}
	local := []netip.Prefix{netip.MustParsePrefix("8.8.4.0/24")}
	servers := []string{
		"broken", "::1", "2001:4860:4860::8888", "0.0.0.0", "127.0.0.1", "224.0.0.1",
		"169.254.1.2", "10.0.0.1", "100.64.1.2", "198.19.255.254",
		"202.114.0.131", "8.8.4.4", "1.1.1.1", "1.1.1.1",
	}
	base := []netip.Addr{
		netip.MustParseAddr("223.5.5.5"), netip.MustParseAddr("114.114.114.114"),
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("180.76.76.76"), netip.MustParseAddr("208.67.222.222"),
	}
	if got := fallbackDNS(servers, campus, local); !slices.Equal(got, append(base, netip.MustParseAddr("1.1.1.1"))) {
		t.Fatal(got)
	}
	if got := fallbackDNS(nil, nil, nil); !slices.Equal(got, base) {
		t.Fatal(got)
	}
	campus = append(campus, netip.MustParsePrefix("208.67.222.222/32"))
	local = append(local, netip.MustParsePrefix("180.76.76.0/24"))
	if got := fallbackDNS(nil, campus, local); !slices.Equal(got, base[:3]) {
		t.Fatalf("overlapping default DNS routes: %v", got)
	}
}
