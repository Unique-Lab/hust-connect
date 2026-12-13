// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !android

package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

const Supported = true
const helperPath = "/usr/libexec/hust-connect-tun"
const HelperProtocolVersion = "hust-connect-tun-v2"
const socketPrefix = "@" + HelperProtocolVersion + "-"

// Check the fixed installation before involving pkexec or touching networking.
func checkHelperProtocol(ctx context.Context, path string) error {
	version, err := runTool(ctx, path, "--protocol-version")
	if err != nil || strings.TrimSpace(string(version)) != HelperProtocolVersion {
		return fmt.Errorf("%w at %s, expected protocol %s, install the helper from the same release", ErrTUNHelperProtocol, path, HelperProtocolVersion)
	}
	return nil
}

func Prepare(ctx context.Context) (Platform, error) {
	if err := ctx.Err(); err != nil {
		return Platform{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return Platform{}, fmt.Errorf("cannot access /dev/net/tun: %w", err)
	}
	if _, err := os.Stat(helperPath); err != nil {
		return Platform{}, fmt.Errorf("%w, install the TUN helper at %s: %w", ErrTUNHelperMissing, helperPath, err)
	}
	if err := checkHelperProtocol(ctx, helperPath); err != nil {
		return Platform{}, err
	}
	if _, err := os.Stat("/usr/bin/pkexec"); err != nil {
		return Platform{}, fmt.Errorf("TUN requires polkit and pkexec: %w", err)
	}
	ip, err := systemTool("ip")
	if err != nil {
		return Platform{}, err
	}
	resolved, err := systemTool("resolvectl")
	if err != nil {
		return Platform{}, fmt.Errorf("%w: %w", ErrTUNDNS, err)
	}

	probe := networkProbe{ip: ip, resolved: resolved, resolvConf: "/etc/resolv.conf", lookup: net.InterfaceByName, addrs: (*net.Interface).Addrs}
	return probe.prepare(ctx)
}

type networkProbe struct {
	ip, resolved, resolvConf string
	lookup                   func(string) (*net.Interface, error)
	addrs                    func(*net.Interface) ([]net.Addr, error)
}

func ipv4Prefixes(addrs []net.Addr) string {
	var prefixes []string
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil && prefix.Addr().Is4() {
			prefixes = append(prefixes, prefix.String())
		}
	}
	slices.Sort(prefixes)
	return strings.Join(prefixes, ",")
}

func (probe networkProbe) prepare(ctx context.Context) (Platform, error) {
	if err := checkReservedRoutes(ctx, probe.ip); err != nil {
		if errors.Is(err, ErrTUNRouteConflict) && !errors.Is(err, errActiveSession) {
			return Platform{}, fmt.Errorf("%w, disconnect the overlapping VPN or use manual proxy mode", ErrTUNRouteConflict)
		}
		return Platform{}, err
	}
	initial, err := probe.uplink(ctx)
	if err != nil {
		return Platform{}, err
	}
	return Platform{
		Dialer:    boundDialer(initial.dev, initial.dns),
		PublicDNS: initial.dns,
		check: func(ctx context.Context) error {
			current, err := probe.uplink(ctx)
			if err != nil {
				return err
			}
			if current.dns != initial.dns {
				return fmt.Errorf("%w: DNS server changed, reconnect to use the current network", ErrTUNDNS)
			}
			if current != initial {
				return fmt.Errorf("%w, reconnect to use the current network", ErrTUNUplink)
			}
			return nil
		},
	}, nil
}

type uplink struct {
	dev, gateway, source string
	index, metric        int
	dns                  netip.AddrPort
}

// Do not check reserved routes here. Once attached, the helper owns them.
func (probe networkProbe) uplink(ctx context.Context) (uplink, error) {
	resolvConf, err := os.ReadFile(probe.resolvConf)
	if err != nil {
		return uplink{}, fmt.Errorf("%w: %w", ErrTUNDNS, err)
	}
	if !usesResolvedStub(string(resolvConf)) {
		return uplink{}, fmt.Errorf("%w, enable the systemd-resolved stub at 127.0.0.53 or use manual proxy mode", ErrTUNDNS)
	}

	output, err := runTool(ctx, probe.ip, "-json", "-4", "route", "show", "table", "main", "default")
	if err != nil {
		return uplink{}, fmt.Errorf("%w: %w", ErrTUNUplink, err)
	}
	type defaultRoute struct {
		Dev, Gateway, PrefSrc string
		Flags                 []string
		Metric                int
	}
	var defaults []defaultRoute
	if err := json.Unmarshal(output, &defaults); err != nil {
		return uplink{}, fmt.Errorf("read IPv4 default routes: %w", err)
	}
	slices.SortStableFunc(defaults, func(a, b defaultRoute) int {
		return a.Metric - b.Metric
	})
	var active bool
	for _, route := range defaults {
		if slices.Contains(route.Flags, "linkdown") || slices.Contains(route.Flags, "dead") {
			continue
		}
		iface, err := probe.lookup(route.Dev)
		if err != nil || iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) == 0 {
			continue
		}
		// DHCP can replace the local address without updating a default route.
		if route.PrefSrc == "" {
			addrs, err := probe.addrs(iface)
			if err != nil {
				return uplink{}, fmt.Errorf("read uplink IPv4 addresses: %w", err)
			}
			route.PrefSrc = ipv4Prefixes(addrs)
			if route.PrefSrc == "" {
				continue
			}
		}
		active = true
		servers, err := runTool(ctx, probe.resolved, "dns", iface.Name)
		if err != nil {
			return uplink{}, fmt.Errorf("%w, check systemd-resolved with resolvectl status", ErrTUNDNS)
		}
		if dns := parseLinkDNS(string(servers), iface.Name); dns.IsValid() {
			return uplink{
				dev: iface.Name, index: iface.Index, dns: dns,
				gateway: route.Gateway, source: route.PrefSrc, metric: route.Metric,
			}, nil
		}
	}
	if active {
		return uplink{}, fmt.Errorf("%w, check resolvectl dns before reconnecting", ErrTUNDNS)
	}
	return uplink{}, fmt.Errorf("%w, check the IPv4 default route before reconnecting", ErrTUNUplink)
}

func usesResolvedStub(config string) bool {
	stub := false
	for line := range strings.Lines(config) {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if fields[1] != "127.0.0.53" {
				return false
			}
			stub = true
		}
	}
	return stub
}

func parseLinkDNS(output, iface string) netip.AddrPort {
	// resolvectl prints "Link N (device): address address ...".
	_, servers, ok := strings.Cut(output, "):")
	if !ok {
		return netip.AddrPort{}
	}
	for _, server := range strings.Fields(servers) {
		ip, err := netip.ParseAddr(server)
		if err == nil && !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsMulticast() {
			if ip.Is6() && ip.IsLinkLocalUnicast() && ip.Zone() == "" {
				ip = ip.WithZone(iface)
			}
			return netip.AddrPortFrom(ip, 53)
		}
	}
	return netip.AddrPort{}
}

func boundDialer(iface string, dns netip.AddrPort) *net.Dialer {
	dialer := &net.Dialer{ControlContext: func(_ context.Context, _, _ string, conn syscall.RawConn) error {
		var bindErr error
		if err := conn.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), iface) }); err != nil {
			return err
		}
		return bindErr
	}}
	dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, dns.String())
	}}
	return dialer
}

func (Platform) Open(ctx context.Context, prefixes []netip.Prefix, domains []string) (Attachment, error) {
	cfg := tunnelConfig{Prefixes: prefixes, Domains: splitDNSSuffixes(domains)}
	log.Infof("tun", "Linux TUN resources: %d IPv4 routes, %d DNS suffixes from %d domains", len(prefixes), len(cfg.Domains), len(domains))
	if err := cfg.validate(); err != nil {
		return Attachment{}, fmt.Errorf("%w: %w, use manual proxy mode", ErrTUNPolicy, err)
	}
	if err := ctx.Err(); err != nil {
		return Attachment{}, err
	}
	device, err := openDevice(ctx, cfg)
	if err != nil {
		return Attachment{}, err
	}
	return Attachment{Packets: device, MTU: deviceMTU, DNS: dnsAddr, DomainPrefix: domainPrefix}, nil
}

func splitDNSSuffixes(domains []string) []string {
	present := make(map[string]bool, len(domains))
	for _, domain := range domains {
		present[domain] = true
	}
	var suffixes []string
	for domain := range present {
		parent := domain
		for {
			_, rest, ok := strings.Cut(parent, ".")
			if !ok {
				suffixes = append(suffixes, domain)
				break
			}
			if present[rest] {
				break
			}
			parent = rest
		}
	}
	slices.Sort(suffixes)
	return suffixes
}

type helperProcess struct {
	done chan struct{}
	err  error // published by closing done
}

func helperError(err error, stderr string) error {
	if err == nil {
		return nil
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() == 126 {
		return ErrTUNAuthorizationCanceled
	}
	if detail := strings.TrimSpace(stderr); detail != "" {
		return fmt.Errorf("TUN helper: %s", detail)
	}
	return fmt.Errorf("TUN helper: %w", err)
}

func (p *helperProcess) wait(timeout time.Duration) error {
	select {
	case <-p.done:
		return p.err
	case <-time.After(timeout):
		return fmt.Errorf("%w: timed out waiting for helper exit", ErrTUNCleanup)
	}
}

// After the helper accepts the configuration, a clean exit confirms
// rollback. A canceled setup must not hide a failed helper exit.
func (p *helperProcess) setupFailure(ctx context.Context, cause error) error {
	waitErr := p.wait(18 * time.Second)
	if ctx.Err() != nil {
		cause = ctx.Err()
		if waitErr != nil && !errors.Is(waitErr, ErrTUNCleanup) {
			waitErr = fmt.Errorf("%w: %w", ErrTUNCleanup, waitErr)
		}
	}
	return errors.Join(cause, waitErr)
}

func openDevice(ctx context.Context, cfg tunnelConfig) (_ *packetDevice, err error) {
	addr := &net.UnixAddr{Name: socketPrefix + rand.Text(), Net: "unix"}
	listener, err := net.ListenUnix(addr.Net, addr)
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	pipe, err := cfg.encode()
	if err != nil {
		return nil, err
	}

	// Authentication may involve a desktop prompt. The established session
	// is supervised by the socket so cancellation can run helper cleanup.
	cmd := exec.Command("/usr/bin/pkexec", helperPath, addr.Name)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	p := &helperProcess{done: make(chan struct{})}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		err := cmd.Wait()
		p.err = helperError(err, stderr.String())
		close(p.done)
		_ = listener.Close()
	}()
	stopAccept := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopAccept()
	conn, err := listener.AcceptUnix()
	if err != nil {
		if ctx.Err() != nil {
			_ = cmd.Process.Kill()
			return nil, ctx.Err()
		}
		select {
		case <-p.done:
			if p.err != nil {
				return nil, p.err
			}
		default:
			_ = cmd.Process.Kill()
		}
		return nil, err
	}
	if err := checkPeer(conn, 0); err != nil {
		_ = conn.Close()
		_ = cmd.Process.Kill()
		return nil, err
	}
	// A trusted helper may have changed host settings. Closing the socket
	// requests rollback before we report a failed or canceled setup.
	defer func() {
		if err == nil {
			return
		}
		_ = conn.Close()
		err = p.setupFailure(ctx, err)
	}()
	stopSetup := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopSetup()
	_ = conn.SetDeadline(time.Now().Add(18 * time.Second))
	if _, err = conn.Write(pipe); err != nil {
		return nil, err
	}
	fd, err := receiveDevice(conn)
	if err != nil {
		return nil, err
	}
	if !stopSetup() {
		_ = unix.Close(fd)
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	file := os.NewFile(uintptr(fd), deviceName)
	device := &packetDevice{file: file, conn: conn, process: p}
	go func() {
		<-p.done
		_ = file.Close()
	}()
	return device, nil
}

type packetDevice struct {
	file    *os.File
	conn    *net.UnixConn
	process *helperProcess
	once    sync.Once
	err     error
}

func (d *packetDevice) Read(p []byte) (int, error)  { return d.file.Read(p) }
func (d *packetDevice) Write(p []byte) (int, error) { return d.file.Write(p) }

func (d *packetDevice) Close() error {
	d.once.Do(func() {
		fileErr := d.file.Close()
		if errors.Is(fileErr, os.ErrClosed) {
			fileErr = nil
		}
		// Closing the control socket tells the helper to revert DNS and
		// close its last reference to the non-persistent kernel device.
		_ = d.conn.Close()
		d.err = errors.Join(fileErr, d.process.wait(8*time.Second))
		if d.err != nil {
			d.err = fmt.Errorf("%w: %w", ErrDesktopTUN, d.err)
		}
	})
	return d.err
}
