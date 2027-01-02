// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
)

const tunMTU = 1400

var (
	errTUN     = errors.New("establish Android VPN")
	errProtect = errors.New("protect Android underlay socket")
)

// VPNPlatform supplies the Android TUN and binds sockets to one physical network.
// EstablishTUN transfers ownership of the nonblocking descriptor on success.
type VPNPlatform interface {
	LoginAuthorized()
	EstablishTUN(address, dns, routes string, mtu int32) (int32, error)
	ProtectSocket(fd int32) bool
}

func (c *Client) StartVPN(platform VPNPlatform, publicDNS, localPrefixes string) bool {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()

	servers := strings.Fields(publicDNS)
	if len(servers) == 0 {
		return false
	}
	server, err := netip.ParseAddr(servers[0])
	if platform == nil || err != nil || server.IsUnspecified() || server.IsMulticast() {
		return false
	}
	var local []netip.Prefix
	for _, value := range strings.Fields(localPrefixes) {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return false
		}
		local = append(local, prefix.Masked())
	}

	upstream := netip.AddrPortFrom(server, 53)
	dialer := protectedDialer(platform, upstream)
	return c.startSession(context.Background(), controller.Options{
		Mode:        controller.ModeTUN,
		Gateway:     controller.DefaultGateway,
		StateFile:   c.statePath,
		LoginMethod: caslogin.LoginMethod(""),
		ChallengeHandler: authchallenge.HandlerFunc(func(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			response, err := c.handleLogin(challenge)
			if err == nil {
				platform.LoginAuthorized()
			}
			return response, err
		}),
		TUN: &controller.TUNConfig{
			UnderlayDialer: dialer,
			PublicDNS:      upstream,
			Open: func(ctx context.Context, prefixes []netip.Prefix) (core.PacketDevice, core.TUNOptions, error) {
				return openTUN(ctx, platform, prefixes, local, servers)
			},
		},
	})
}

func protectedDialer(platform VPNPlatform, upstream netip.AddrPort) *net.Dialer {
	dialer := &net.Dialer{Control: func(_, _ string, socket syscall.RawConn) error {
		var protected bool
		if err := socket.Control(func(fd uintptr) { protected = platform.ProtectSocket(int32(fd)) }); err != nil {
			return err
		}
		if !protected {
			return errProtect
		}
		return nil
	}}
	// Hostname lookup must use the same protected path as the connection.
	dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, upstream.String())
	}}
	return dialer
}

// Some Android builds append public resolvers without exposing them in
// LinkProperties. Include the public DNS routes observed on aTrust for Android.
func fallbackDNS(servers []string, campus, local []netip.Prefix) []netip.Addr {
	defaults := []string{"223.5.5.5", "114.114.114.114", "8.8.8.8", "180.76.76.76", "208.67.222.222"}
	var result []netip.Addr
	for _, value := range append(defaults, servers...) {
		ip, err := netip.ParseAddr(value)
		if err != nil || !core.IsPublicTUNIPv4(ip) || slices.Contains(result, ip) {
			continue
		}
		// A /32 captures every port. Leave on-link hosts and existing VPN
		// resources to their original routes.
		contains := func(p netip.Prefix) bool { return p.Contains(ip) }
		if !slices.ContainsFunc(local, contains) && !slices.ContainsFunc(campus, contains) {
			result = append(result, ip)
		}
	}
	return result
}

func openTUN(ctx context.Context, platform VPNPlatform, campus, local []netip.Prefix, servers []string) (core.PacketDevice, core.TUNOptions, error) {
	reserved := reservedPrefix(campus, local)
	if !reserved.IsValid() {
		return nil, core.TUNOptions{}, fmt.Errorf("%w: no free IPv4 space for virtual DNS and domain routes", errTUN)
	}
	domain := netip.PrefixFrom(reserved.Addr(), 20)
	// Keep the interface and DNS at the end of the /19, outside the fake /20.
	base := reserved.Addr().As4()
	base[2] += 31
	base[3] = 253
	link := netip.PrefixFrom(netip.AddrFrom4(base), 30)
	dns := link.Addr().Next()
	fallback := fallbackDNS(servers, campus, local)
	routes := make([]string, 0, len(campus)+2+len(fallback))
	for _, prefix := range campus {
		routes = append(routes, prefix.String())
	}
	routes = append(routes, domain.String(), netip.PrefixFrom(dns, 32).String())
	for _, ip := range fallback {
		routes = append(routes, netip.PrefixFrom(ip, 32).String())
	}
	if err := ctx.Err(); err != nil {
		return nil, core.TUNOptions{}, err
	}
	fd, err := platform.EstablishTUN(link.String(), dns.String(), strings.Join(routes, "\n"), tunMTU)
	if err != nil {
		return nil, core.TUNOptions{}, fmt.Errorf("%w: %w", errTUN, err)
	}
	file := os.NewFile(uintptr(fd), "Android TUN")
	if file == nil {
		return nil, core.TUNOptions{}, errTUN
	}
	// Stop may have raced with EstablishTUN. Keep ownership until Open succeeds.
	err = ctx.Err()
	if err == nil {
		if pollErr := file.SetReadDeadline(time.Time{}); pollErr != nil {
			err = fmt.Errorf("%w: %w", errTUN, pollErr)
		}
	}
	if err != nil {
		if closeErr := core.CloseTUNDevice(tunDevice{file}); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		return nil, core.TUNOptions{}, err
	}
	return tunDevice{file}, core.TUNOptions{LocalAddr: link.Addr(), DNS: dns, FallbackDNS: fallback, DomainPrefix: domain}, nil
}

func reservedPrefix(campus, local []netip.Prefix) netip.Prefix {
	// RFC 2544 benchmarking space, checked against the uplink and campus ranges.
	for block := 15; block >= 0; block-- {
		prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, byte(18 + block/8), byte(block % 8 * 32), 0}), 19)
		free := true
		for _, prefixes := range [][]netip.Prefix{campus, local} {
			for _, used := range prefixes {
				if prefix.Overlaps(used) {
					free = false
					break
				}
			}
		}
		if free {
			return prefix
		}
	}
	return netip.Prefix{}
}

type tunDevice struct{ *os.File }

func (d tunDevice) ReadPacket(p []byte) (int, error)  { return d.Read(p) }
func (d tunDevice) WritePacket(p []byte) (int, error) { return d.Write(p) }
func (tunDevice) MTU() uint32                         { return tunMTU }

func GatewayHost() string {
	host, _, _ := net.SplitHostPort(controller.DefaultGateway)
	return host
}
