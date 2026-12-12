// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !android

package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const deviceName = "husttun0"
const deviceMTU = 1400
const maxConfigSize = 4 << 20
const maxLinkDNSDomains = 1024

var (
	linkPrefix   = netip.MustParsePrefix("198.19.255.253/30")
	dnsAddr      = netip.MustParseAddr("198.19.255.254")
	domainPrefix = netip.MustParsePrefix("198.19.224.0/20")
	domainLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	socketName   = regexp.MustCompile(`^` + socketPrefix + `[A-Z2-7]{26,64}$`)
)

type tunnelConfig struct {
	Prefixes []netip.Prefix
	Domains  []string
}

func (cfg tunnelConfig) validate() error {
	if len(cfg.Domains) == 0 || len(cfg.Domains) > maxLinkDNSDomains {
		return fmt.Errorf("cannot configure %d split DNS domains on a single TUN link (limit %d)", len(cfg.Domains), maxLinkDNSDomains)
	}
	for _, prefix := range cfg.Prefixes {
		if !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix != prefix.Masked() ||
			prefix.Overlaps(linkPrefix.Masked()) || prefix.Overlaps(domainPrefix) {
			return errors.New("unsupported or conflicting TUN route")
		}
	}
	for _, domain := range cfg.Domains {
		if len(domain) > 253 || !strings.Contains(domain, ".") {
			return errors.New("invalid split DNS domain")
		}
		for label := range strings.SplitSeq(domain, ".") {
			if !domainLabel.MatchString(label) {
				return errors.New("invalid split DNS domain")
			}
		}
	}
	return nil
}

func (cfg tunnelConfig) encode() ([]byte, error) {
	payload, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if len(payload) > maxConfigSize {
		return nil, fmt.Errorf("TUN configuration for %d IPv4 routes and %d DNS domains exceeds %d bytes",
			len(cfg.Prefixes), len(cfg.Domains), maxConfigSize)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...), nil
}

func readConfig(reader io.Reader) (tunnelConfig, error) {
	var cfg tunnelConfig
	var size [4]byte
	if _, err := io.ReadFull(reader, size[:]); err != nil {
		return cfg, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxConfigSize {
		return cfg, fmt.Errorf("invalid TUN configuration size %d bytes", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(payload, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.validate()
}

func systemTool(name string) (string, error) {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path := filepath.Join(dir, name)
		if stat, err := os.Stat(path); err == nil && stat.Mode().IsRegular() && stat.Mode().Perm()&0111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("TUN requires %s", name)
}

func runTool(ctx context.Context, tool string, args ...string) ([]byte, error) {
	return runToolInput(ctx, nil, tool, args...)
}

func runToolInput(ctx context.Context, input io.Reader, tool string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdin = input
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "SYSTEMD_PAGER=cat"}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w %s", filepath.Base(tool), args[0], err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func checkPeer(conn *net.UnixConn, uid uint32) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var credentials *unix.Ucred
	if err := raw.Control(func(fd uintptr) {
		credentials, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if err != nil {
		return err
	}
	if credentials.Uid != uid {
		return errors.New("TUN helper socket peer has the wrong UID")
	}
	return nil
}

func receiveDevice(conn *net.UnixConn) (int, error) {
	var data [1]byte
	control := make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(data[:], control)
	if err != nil {
		return -1, err
	}
	messages, err := unix.ParseSocketControlMessage(control[:oobn])
	if err != nil {
		return -1, err
	}
	var fds []int
	for _, message := range messages {
		if received, err := unix.ParseUnixRights(&message); err == nil {
			fds = append(fds, received...)
		}
	}
	if n != 1 || data[0] != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || len(fds) != 1 {
		for _, fd := range fds {
			_ = unix.Close(fd)
		}
		return -1, errors.New("TUN helper returned an invalid device descriptor")
	}
	return fds[0], nil
}

// RunHelper is the only privileged entry point. The caller UID comes from
// pkexec, and the helper keeps the non-persistent TUN alive until socket EOF.
func RunHelper(socket string) (runErr error) {
	uid, err := strconv.ParseUint(os.Getenv("PKEXEC_UID"), 10, 32)
	if os.Geteuid() != 0 || err != nil || uid == 0 || !socketName.MatchString(socket) {
		return errors.New("the TUN helper requires pkexec from an unprivileged desktop session")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := checkPeer(conn, uint32(uid)); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	cfg, err := readConfig(conn)
	if errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET) {
		return nil
	}
	if err != nil {
		return err
	}
	setup, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	ip, err := systemTool("ip")
	if err != nil {
		return err
	}
	resolved, err := systemTool("resolvectl")
	if err != nil {
		return err
	}
	if err := checkReservedRoutes(setup, ip); err != nil {
		return err
	}
	fd, err := openTUN()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := setupRoutes(setup, ip, cfg.Prefixes); err != nil {
		return err
	}
	defer func() {
		// The helper owns the link here even if the GUI was killed.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := runTool(ctx, resolved, "revert", deviceName); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("revert split DNS: %w", err))
		}
	}()
	if err := setupDNS(setup, resolved, cfg.Domains); err != nil {
		return err
	}
	if _, _, err := conn.WriteMsgUnix([]byte{1}, unix.UnixRights(fd), nil); err != nil {
		if errors.Is(err, unix.EPIPE) || errors.Is(err, unix.ECONNRESET) {
			return nil
		}
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	var control [1]byte
	if _, err := conn.Read(control[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET) {
			return nil
		}
		return fmt.Errorf("read TUN control socket: %w", err)
	}
	return errors.New("unexpected data on the TUN control socket")
}

func openTUN() (int, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return -1, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	request, err := unix.NewIfreq(deviceName)
	if err == nil {
		request.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, request)
	}
	if err != nil {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("create %s: %w", deviceName, err)
	}
	return fd, nil
}

var errActiveSession = fmt.Errorf("%w: another husttun0 session is active, disconnect it before retrying", ErrTUNRouteConflict)

func checkReservedRoutes(ctx context.Context, ip string) error {
	output, err := runTool(ctx, ip, "-json", "-4", "route", "show", "table", "all")
	if err != nil {
		return err
	}
	var routes []struct {
		Dst string
		Dev string
	}
	if err := json.Unmarshal(output, &routes); err != nil {
		return err
	}
	for _, route := range routes {
		if route.Dev == deviceName {
			return errActiveSession
		}
		prefix, err := netip.ParsePrefix(route.Dst)
		if err != nil {
			if addr, err := netip.ParseAddr(route.Dst); err == nil {
				prefix = netip.PrefixFrom(addr, 32)
			}
		}
		if prefix.Overlaps(domainPrefix) || prefix.Overlaps(linkPrefix.Masked()) {
			return fmt.Errorf("%w: route %s on %s", ErrTUNRouteConflict, route.Dst, route.Dev)
		}
	}
	return nil
}

func setupRoutes(ctx context.Context, ip string, prefixes []netip.Prefix) error {
	var commands bytes.Buffer
	fmt.Fprintf(&commands, "link set dev %s mtu %d up\n", deviceName, deviceMTU)
	fmt.Fprintf(&commands, "address add %s dev %s\n", linkPrefix, deviceName)
	fmt.Fprintf(&commands, "route add %s dev %s\n", domainPrefix, deviceName)
	for _, prefix := range prefixes {
		fmt.Fprintf(&commands, "route add %s dev %s metric 5\n", prefix, deviceName)
	}
	_, err := runToolInput(ctx, &commands, ip, "-4", "-batch", "-")
	return err
}

func setupDNS(ctx context.Context, resolved string, domains []string) error {
	for _, args := range [][]string{
		{"default-route", deviceName, "no"},
		{"dnssec", deviceName, "no"},
		{"dnsovertls", deviceName, "no"},
		{"dns", deviceName, dnsAddr.String()},
	} {
		if _, err := runTool(ctx, resolved, args...); err != nil {
			return err
		}
	}
	args := []string{"domain", deviceName}
	for _, domain := range domains {
		args = append(args, "~"+domain)
	}
	_, err := runTool(ctx, resolved, args...)
	return err
}
