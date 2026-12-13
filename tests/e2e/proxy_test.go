// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestCLIConnect(t *testing.T) {
	l := newLab(t)
	s := setup(t, l, false, &secureOrigin{campusHandler(l), l.cert})
	p := s.connect(t)
	c := proxyClient(l.http)
	ca, err := os.ReadFile(l.ca)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatal("cannot read lab trust")
	}
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: roots}
	checkBody(t, c, "https://portal.campus.test:8080", "/connect")
	c.CloseIdleConnections()
	s.stop(t, p)
	if l.events.count("node", "tcp") != 1 || l.events.count("service", "hit") != 1 {
		t.Fatal("missing CONNECT flow")
	}
}

func TestCLISocks(t *testing.T) {
	l := newLab(t)
	s := setup(t, l, false, campusHandler(l))
	p := s.connect(t)
	for _, tc := range []struct{ scheme, host string }{{"socks5", "192.0.2.10"}, {"socks5h", "portal.campus.test"}} {
		c := proxyClient(l.http)
		c.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: tc.scheme, Host: l.socks})
		checkBody(t, c, "http://"+tc.host+":8080", "/"+tc.scheme)
		c.CloseIdleConnections()
	}
	s.stop(t, p)
	if l.events.count("node", "tcp") != 2 || l.dns.count("portal.campus.test") != 0 {
		t.Fatal("unexpected SOCKS path")
	}
}

func TestCLIPayload(t *testing.T) { runPayloads(t, 4, 16) }

func TestCLIUpgrade(t *testing.T) {
	for _, mode := range []string{"exchange", "early-close", "backpressure", "half-close"} {
		t.Run(mode, func(t *testing.T) { upgrade(t, mode) })
	}
}

func TestCLIStopSetup(t *testing.T) {
	for _, phase := range [][2]string{{"gateway", "resume"}, {"gateway", "resources"}, {"node", "probing"}, {"node", "vip_requested"}} {
		t.Run(phase[1], func(t *testing.T) {
			l := newLab(t)
			l.events.pause = phase[0] + "/" + phase[1]
			s := setup(t, l, false, campusHandler(l))
			p := l.start(t, s.g.addr)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			if !l.events.wait(ctx, phase[0], phase[1]) {
				t.Fatal("setup barrier not reached")
			}
			p.stop(t)
			assertFree(t, l.http, l.socks)
			if l.events.count("service", "hit") != 0 || l.events.count("node", "tcp") != 0 {
				t.Fatal("incomplete setup delivered data")
			}
		})
	}
}

func TestCLIStopTransfer(t *testing.T) {
	for _, mode := range []string{"download", "idle", "slow-reader"} {
		t.Run(mode, func(t *testing.T) {
			l := newLab(t)
			s := setup(t, l, false, blockingOrigin(l, mode))
			p := s.connect(t)
			c := proxyClient(l.http)
			defer c.CloseIdleConnections()
			resp, err := c.Get(portal + "/" + mode)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			buf := make([]byte, 5)
			if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "begin" {
				t.Fatal("missing stream prefix")
			}
			if mode == "idle" {
				if b, err := io.ReadAll(resp.Body); err != nil || len(b) != 0 {
					t.Fatal("expected complete initial response")
				}
			}
			if s.n.Active.Load() == 0 {
				t.Fatal("no active connection")
			}
			s.stop(t, p)
			if mode != "idle" {
				if _, err := io.Copy(io.Discard, resp.Body); err == nil {
					t.Fatal("interrupted stream completed")
				}
			}
		})
	}
}

type rawOrigin struct {
	http.Handler
	serve func(net.Conn)
}

func (o rawOrigin) ServeTunnel(c net.Conn) { o.serve(c) }

func upgrade(t *testing.T, mode string) {
	l := newLab(t)
	origin := rawOrigin{campusHandler(l), func(c net.Conn) {
		r := bufio.NewReader(c)
		if mode != "half-close" {
			req, err := http.ReadRequest(r)
			if err != nil || req.Header.Get("Upgrade") != "lab" {
				t.Error("invalid upgrade")
				return
			}
			io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: lab\r\n\r\n")
		}
		if mode == "early-close" {
			return
		}
		if line, err := r.ReadString('\n'); err != nil || line != "ping\n" {
			t.Error("invalid upstream data")
			return
		}
		if mode == "half-close" {
			if _, err := r.ReadByte(); err != io.EOF {
				t.Error("expected half close")
				return
			}
		}
		io.WriteString(c, "pong\n")
		if mode == "backpressure" {
			block := bytes.Repeat([]byte("b"), 64<<10)
			for range 1024 {
				if _, err := c.Write(block); err != nil {
					l.events.add("origin", "unblocked", "", "closed")
					return
				}
			}
			t.Error("expected blocked sender")
		}
	}}
	s := setup(t, l, false, origin)
	p := s.connect(t)
	c, err := net.DialTimeout("tcp", l.http, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	code := 101
	if mode == "half-close" {
		code = 200
		fmt.Fprint(c, "CONNECT portal.campus.test:8080 HTTP/1.1\r\nHost: portal.campus.test:8080\r\n\r\n")
	} else {
		fmt.Fprintf(c, "GET %s/upgrade HTTP/1.1\r\nHost: portal.campus.test:8080\r\nConnection: Upgrade\r\nUpgrade: lab\r\n\r\n", portal)
	}
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != code {
		t.Fatalf("failed handshake: %v", err)
	}
	if mode == "early-close" {
		if _, err := r.ReadByte(); err != io.EOF {
			t.Fatalf("unexpected close: %v", err)
		}
	} else {
		io.WriteString(c, "ping\n")
		if mode == "half-close" {
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
		}
		if line, err := r.ReadString('\n'); err != nil || line != "pong\n" {
			t.Fatalf("missing reply: %v", err)
		}
	}
	s.stop(t, p)
	if mode == "backpressure" && l.events.count("origin", "unblocked") != 1 {
		t.Fatal("sender not released")
	}
}
