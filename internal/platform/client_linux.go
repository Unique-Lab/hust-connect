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
	"log"
)

const Supported = true
const helperPath = "/usr/libexec/hust-connect-tun"
const HelperProtocolVersion = "hust-connect-tun-v2"
const socketPrefix = "@" + HelperProtocolVersion + "-"

// Check the fixed installation before involving pkexec or touching networking.
func checkHelperProtocol(ctx context.Context, path string) error {
	version, err := runTool(ctx, path, "--protocol-version")
	if err != nil || strings.TrimSpace(string(version)) != HelperProtocolVersion {
		return fmt.Errorf("the TUN helper at %s does not report protocol %s; install the helper from the same release", path, HelperProtocolVersion)
	}
	return nil
}

func Prepare(ctx context.Context) (Platform, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return Platform{}, fmt.Errorf("cannot access /dev/net/tun: %w", err)
	}
	if _, err := os.Stat(helperPath); err != nil {
		return Platform{}, fmt.Errorf("install the TUN helper at %s: %w", helperPath, err)
	}
	if err := checkHelperProtocol(ctx, helperPath); err != nil {
		return Platform{}, err
	}
	if _, err := os.Stat("/usr/bin/pkexec"); err != nil {
		return Platform{}, fmt.Errorf("TUN requires polkit and pkexec: %w", err)
	}
	resolvConf, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return Platform{}, err
	}
	if !usesResolvedStub(string(resolvConf)) {
		return Platform{}, errors.New("split DNS requires the systemd-resolved stub at 127.0.0.53")
	}

	ip, err := systemTool("ip")
	if err != nil {
		return Platform{}, err
	}
	resolved, err := systemTool("resolvectl")
	if err != nil {
		return Platform{}, err
	}
	output, err := runTool(ctx, ip, "-json", "-4", "route", "show", "table", "main", "default")
	if err != nil {
		return Platform{}, err
	}
	type defaultRoute struct {
		Dev    string
		Metric int
	}
	var defaults []defaultRoute
	if err := json.Unmarshal(output, &defaults); err != nil {
		return Platform{}, fmt.Errorf("read IPv4 default routes: %w", err)
	}
	slices.SortStableFunc(defaults, func(a, b defaultRoute) int {
		return a.Metric - b.Metric
	})
	for _, route := range defaults {
		iface, err := net.InterfaceByName(route.Dev)
		if err != nil || iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) == 0 {
			continue
		}
		servers, err := runTool(ctx, resolved, "dns", iface.Name)
		if err != nil {
			return Platform{}, err
		}
		if dns := parseLinkDNS(string(servers), iface.Name); dns.IsValid() {
			bound := boundDialer(iface.Name, dns)
			return Platform{Dialer: bound, PublicDNS: dns}, nil
		}
	}
	return Platform{}, errors.New("no active IPv4 uplink with a systemd-resolved DNS server")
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
	log.Printf("Linux TUN resources: %d IPv4 routes, %d DNS suffixes from %d domains", len(prefixes), len(cfg.Domains), len(domains))
	if err := cfg.validate(); err != nil {
		return Attachment{}, err
	}
	device, err := openDevice(ctx, cfg)
	if err != nil {
		return Attachment{}, err
	}
	return Attachment{Packets: device, MTU: deviceMTU, DNS: dnsAddr, DomainPrefix: domainPrefix}, nil
}

func splitDNSSuffixes(domains []string) []string {
	present := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		present[domain] = struct{}{}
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
			if _, covered := present[rest]; covered {
				break
			}
			parent = rest
		}
	}
	slices.Sort(suffixes)
	return suffixes
}

type helperProcess struct {
	cmd    *exec.Cmd
	done   chan struct{}
	stderr bytes.Buffer
	err    error
}

func (p *helperProcess) failure(fallback error) error {
	select {
	case <-p.done:
		var status *exec.ExitError
		if errors.As(p.err, &status) && status.ExitCode() == 126 {
			return errors.New("TUN authorization was canceled")
		}
		if p.err != nil {
			if detail := strings.TrimSpace(p.stderr.String()); detail != "" {
				return fmt.Errorf("TUN helper: %s", detail)
			}
			return fmt.Errorf("TUN helper: %w", p.err)
		}
	default:
	}
	return fallback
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
	p := &helperProcess{cmd: exec.Command("/usr/bin/pkexec", helperPath, addr.Name), done: make(chan struct{})}
	p.cmd.Stderr = &p.stderr
	if err := p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
		_ = listener.Close()
	}()
	stopAccept := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stopAccept()
	conn, err := listener.AcceptUnix()
	if err != nil {
		if ctx.Err() != nil {
			_ = p.cmd.Process.Kill()
			return nil, ctx.Err()
		}
		return nil, p.failure(err)
	}
	trustedPeer := false
	defer func() {
		if err != nil {
			_ = conn.Close()
			if !trustedPeer {
				_ = p.cmd.Process.Kill()
				return
			}
			select {
			case <-p.done:
				if ctx.Err() != nil {
					err = ctx.Err()
					if cleanupErr := p.failure(nil); cleanupErr != nil {
						err = errors.Join(err, cleanupErr)
					}
					return
				}
				err = p.failure(err)
			case <-time.After(18 * time.Second):
				err = errors.Join(err, errors.New("timed out waiting for TUN setup rollback"))
			}
		}
	}()
	if err = checkPeer(conn, 0); err != nil {
		return nil, err
	}
	trustedPeer = true
	stopSetup := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopSetup()
	_ = conn.SetDeadline(time.Now().Add(18 * time.Second))
	if _, err = conn.Write(pipe); err != nil {
		return nil, err
	}
	fd, err := receiveDevice(conn)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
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
		select {
		case <-d.process.done:
			d.err = errors.Join(fileErr, d.process.failure(nil))
		case <-time.After(8 * time.Second):
			d.err = errors.Join(fileErr, errors.New("timed out waiting for TUN helper cleanup"))
		}
		if d.err != nil {
			d.err = fmt.Errorf("%w: %w", ErrDesktopTUN, d.err)
		}
	})
	return d.err
}
