// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParseUpstreamProxy(t *testing.T) {
	if s, a, err := ParseUpstreamProxy(""); err != nil || s != "" || a != "" {
		t.Fatalf("empty: got %q %q %v", s, a, err)
	}
	if s, a, err := ParseUpstreamProxy("http://127.0.0.1:7890"); err != nil || s != "http" || a != "127.0.0.1:7890" {
		t.Fatalf("http: got %q %q %v", s, a, err)
	}
	if s, a, err := ParseUpstreamProxy("SOCKS5://[::1]:7890"); err != nil || s != "socks5" || a != "[::1]:7890" {
		t.Fatalf("socks5: got %q %q %v", s, a, err)
	}
	for _, bad := range []string{
		"ftp://127.0.0.1:7890",
		"http://user:pass@127.0.0.1:7890",
		"http://127.0.0.1",
		"http://127.0.0.1:99999",
		"http://127.0.0.1:7890/path",
		"127.0.0.1:7890",
	} {
		if _, _, err := ParseUpstreamProxy(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestUpstreamHTTPConnectPreservesHostname(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotTarget := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 && parts[0] == "CONNECT" {
			gotTarget <- parts[1]
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_, _ = io.WriteString(conn, "ok")
	}()
	dial, err := newUpstreamDialer("http://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(t.Context(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf, err := io.ReadAll(conn)
	if err != nil || string(buf) != "ok" {
		t.Fatalf("data = %q, err = %v", buf, err)
	}
	if target := <-gotTarget; target != "example.com:443" {
		t.Fatalf("CONNECT target = %q, want example.com:443", target)
	}
}

func TestUpstreamSOCKS5ConnectPreservesHostname(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	gotTarget := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var greet [3]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{0x05, 0x00})
		var head [4]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		if head[3] != 0x03 {
			return
		}
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return
		}
		host := make([]byte, n[0])
		if _, err := io.ReadFull(conn, host); err != nil {
			return
		}
		var portBuf [2]byte
		if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
			return
		}
		if port := binary.BigEndian.Uint16(portBuf[:]); port != 443 {
			return
		}
		gotTarget <- string(host) + ":443"
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_, _ = io.WriteString(conn, "socks-ok")
	}()
	dial, err := newUpstreamDialer("socks5://"+ln.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dial(t.Context(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf, err := io.ReadAll(conn)
	if err != nil || string(buf) != "socks-ok" {
		t.Fatalf("data = %q, err = %v", buf, err)
	}
	if target := <-gotTarget; target != "example.com:443" {
		t.Fatalf("SOCKS5 target = %q, want example.com:443", target)
	}
}

func TestRouterForwardsNonCampusHostToUpstreamWithoutDNS(t *testing.T) {
	r := newRouter(nil, nil, DomainResources{}, IPIndex{})
	defer r.Close()

	var upstreamTarget string
	r.upstream = func(_ context.Context, _, target string) (net.Conn, error) {
		upstreamTarget = target
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}

	conn, err := r.dialContext(t.Context(), "tcp", "www.google.com:443")
	if err != nil {
		t.Fatalf("upstream dial failed: %v", err)
	}
	conn.Close()
	if upstreamTarget != "www.google.com:443" {
		t.Fatalf("upstream target = %q, want www.google.com:443", upstreamTarget)
	}

	// Campus suffixes must NOT skip DNS/IP policy matching even without a domain rule.
	upstreamTarget = ""
	if conn, err := r.dialContext(t.Context(), "tcp", "portal.hust.edu.cn:443"); err == nil {
		conn.Close()
	}
	if upstreamTarget != "" {
		t.Fatalf("campus host bypassed DNS/IP policy and went to upstream: %q", upstreamTarget)
	}
}

func TestUpstreamHTTPConnectCancellation(t *testing.T) {
	client, proxy := net.Pipe()
	defer proxy.Close()
	proxy.SetReadDeadline(time.Now().Add(2 * time.Second))
	dial, err := newUpstreamDialer("http://127.0.0.1:7890", func(context.Context, string, string) (net.Conn, error) {
		return client, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := dial(ctx, "tcp", "example.test:443")
		done <- err
	}()
	if _, err := http.ReadRequest(bufio.NewReader(proxy)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("CONNECT cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not interrupt CONNECT")
	}
}

func TestIsLoopbackUpstream(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:7890",
		"socks5://127.0.0.2:7890",
		"http://[::1]:7890",
		"http://[::ffff:127.0.0.1]:7890",
		"http://localhost:7890",
		"SOCKS5://LOCALHOST:7890",
	} {
		if !isLoopbackUpstream(raw) {
			t.Errorf("expected loopback for %q", raw)
		}
	}
	for _, raw := range []string{
		"",
		"http://192.168.1.10:7890",
		"http://proxy.example.com:7890",
		"invalid",
	} {
		if isLoopbackUpstream(raw) {
			t.Errorf("expected non-loopback for %q", raw)
		}
	}
}

func TestMatchesListener(t *testing.T) {
	cases := []struct {
		upstream string
		listen   string
		want     bool
	}{
		{"127.0.0.1:1081", "127.0.0.1:1081", true},
		{"localhost:1081", "127.0.0.1:1081", true},
		{"LOCALHOST:1081", "127.0.0.1:1081", true},
		{"127.0.0.2:1081", "127.0.0.1:1081", true},
		{"[::1]:1081", "127.0.0.1:1081", true},
		{"[::ffff:127.0.0.1]:1081", "127.0.0.1:1081", true},
		{"localhost:1081", "0.0.0.0:1081", true},
		{"127.0.0.1:1081", "[::]:1081", true},
		{"127.0.0.1:1081", ":1081", true},
		{"192.168.1.2:1081", "192.168.1.2:1081", true},
		{"127.0.0.1:7890", "127.0.0.1:1081", false},
		{"192.168.1.2:1081", "127.0.0.1:1081", false},
		{"192.168.1.2:1081", "0.0.0.0:1081", false},
		{"127.0.0.1:0", "127.0.0.1:0", false},
	}
	for _, tc := range cases {
		if got := MatchesListener(tc.upstream, tc.listen); got != tc.want {
			t.Errorf("MatchesListener(%q, %q) = %v, want %v", tc.upstream, tc.listen, got, tc.want)
		}
	}
}
