// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ParseUpstreamProxy validates an upstream HTTP or SOCKS5 proxy URL (no auth).
// Returns the normalized scheme ("http" or "socks5") and host:port address.
func ParseUpstreamProxy(raw string) (scheme, addr string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", errors.New("invalid upstream proxy URL")
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "socks5" {
		return "", "", errors.New("upstream proxy must use http:// or socks5://")
	}
	if u.User != nil {
		return "", "", errors.New("authenticated upstream proxy is not supported")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", errors.New("upstream proxy URL must not include path, query, or fragment")
	}
	host := u.Hostname()
	portText := u.Port()
	if host == "" || portText == "" {
		return "", "", errors.New("upstream proxy requires both host and port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", "", errors.New("upstream proxy port must be between 1 and 65535")
	}
	return scheme, net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func isLoopbackUpstream(raw string) bool {
	_, addr, err := ParseUpstreamProxy(raw)
	if err != nil || addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return isLoopbackHost(host)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

func isUnspecifiedHost(host string) bool {
	if host == "" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsUnspecified()
}

// MatchesListener reports whether an upstream proxy host:port can loop back
// into a local listener address (including localhost, IPv4/IPv6 loopback
// aliases, IPv4-mapped IPv6 addresses, and unspecified bind addresses).
func MatchesListener(upstreamAddr, listenAddr string) bool {
	uHost, uPortText, err := net.SplitHostPort(upstreamAddr)
	if err != nil {
		return false
	}
	lHost, lPortText, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	uPort, err1 := strconv.Atoi(uPortText)
	lPort, err2 := strconv.Atoi(lPortText)
	if err1 != nil || err2 != nil || lPort == 0 || uPort != lPort {
		return false
	}
	uIP, uErr := netip.ParseAddr(uHost)
	lIP, lErr := netip.ParseAddr(lHost)
	if uErr == nil && lErr == nil && uIP.Unmap() == lIP.Unmap() {
		return true
	}
	if strings.EqualFold(uHost, lHost) {
		return true
	}
	if isLoopbackHost(uHost) && isLoopbackHost(lHost) {
		return true
	}
	if isUnspecifiedHost(lHost) && (isLoopbackHost(uHost) || isUnspecifiedHost(uHost)) {
		return true
	}
	return false
}

func newUpstreamDialer(raw string, base func(context.Context, string, string) (net.Conn, error)) (func(context.Context, string, string) (net.Conn, error), error) {
	scheme, proxyAddr, err := ParseUpstreamProxy(raw)
	if err != nil || scheme == "" {
		return nil, err
	}
	if base == nil {
		var d net.Dialer
		base = d.DialContext
	}
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("upstream proxy does not support %s", network)
		}
		rawConn, err := base(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("dial upstream proxy %s: %w", proxyAddr, err)
		}
		stop := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
		defer stop()
		conn := rawConn
		if scheme == "http" {
			conn, err = dialHTTPConnect(rawConn, target)
		} else {
			err = dialSOCKS5Connect(conn, target)
		}
		if err != nil {
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		return conn, nil
	}, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func dialHTTPConnect(conn net.Conn, target string) (net.Conn, error) {
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	if err := req.Write(conn); err != nil {
		return conn, fmt.Errorf("upstream HTTP CONNECT write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return conn, fmt.Errorf("upstream HTTP CONNECT read: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return conn, fmt.Errorf("upstream HTTP CONNECT failed: %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func dialSOCKS5Connect(conn net.Conn, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid target address: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid target port")
	}
	// Greeting: SOCKS5, 1 method, no auth (0x00).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fmt.Errorf("upstream SOCKS5 greeting: %w", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return fmt.Errorf("upstream SOCKS5 method reply: %w", err)
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		return errors.New("upstream SOCKS5 proxy rejected no-auth greeting")
	}
	// CONNECT request keeping hostname as ATYP=0x03 when not an IP literal.
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a := ip.As4()
			req = append(req, 0x01)
			req = append(req, a[:]...)
		} else {
			a := ip.As16()
			req = append(req, 0x04)
			req = append(req, a[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return errors.New("invalid target hostname length")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("upstream SOCKS5 connect write: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("upstream SOCKS5 connect reply: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("upstream SOCKS5 connect failed: code %d", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fmt.Errorf("upstream SOCKS5 reply length: %w", err)
		}
		skip = int(l[0]) + 2
	default:
		return fmt.Errorf("upstream SOCKS5 unknown address type %d", head[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		return fmt.Errorf("upstream SOCKS5 reply discard: %w", err)
	}
	return nil
}
