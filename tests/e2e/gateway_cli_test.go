// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func browserLab(t *testing.T) *lab {
	t.Helper()
	l := newLab(t)
	leaf, err := x509.ParseCertificate(l.cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	// Scope Chrome's certificate exception to this test's ephemeral leaf key.
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	script := "#!/bin/sh\necho $$ >> chrome.pid\nexec /usr/bin/google-chrome --headless --disable-gpu --ignore-certificate-errors-spki-list=" + base64.StdEncoding.EncodeToString(pin[:]) + " \"$@\"\n"
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "google-chrome"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	l.env = append(l.env, "PATH="+bin+":/usr/bin:/bin")
	return l
}

func gatewayNode(t *testing.T, l *lab) *node {
	t.Helper()
	return startNode(t, l.cert, l.sid, appID, false, campusHandler(l), func(event string) { l.events.add("node", event, "", "ok") })
}

func checkGatewaySession(t *testing.T, l *lab, g *gateway, n *node) {
	t.Helper()
	p := l.start(t, g.addr, "--login=browser")
	p.ready(t)
	s := scenario{l, g, n}
	s.fetch(t, "/"+rand.Text(), 200)
	s.stop(t, p)
	data, err := os.ReadFile(l.state)
	if err != nil {
		t.Fatal(err)
	}
	var state auth.ClientAuthData
	if json.Unmarshal(data, &state) != nil || state.Gateway != g.addr || len(state.Cookies) != 1 || state.Cookies[0] != (auth.Cookie{Name: "sid", Value: l.sid, Scheme: "https", Host: g.addr}) {
		t.Fatal("saved session does not match the current gateway")
	}
}

func assertChromeExited(t *testing.T, l *lab) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(l.dir, "chrome.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 || syscall.Kill(pid, 0) != syscall.ESRCH {
		t.Fatal("expected exactly one Chrome launch and clean exit")
	}
}

func TestCLIOAuth(t *testing.T) {
	l := browserLab(t)
	n := gatewayNode(t, l)
	g := newGateway(t, l.cert, n.Addr, l.sid, l.events)
	g.enableOAuth("grant", "")
	for i := 1; i <= 2; i++ {
		checkGatewaySession(t, l, g, n)
		assertChromeExited(t, l)
		if l.events.count("gateway", "authorize") != 1 || l.events.count("gateway", "authenticated") != 1 || l.events.count("gateway", "resume") != i-1 || l.events.count("node", "tcp") != i || l.events.count("service", "hit") != i {
			t.Fatal("expected one browser login and one tunnel per startup")
		}
	}
}

func TestCLIReauthorize(t *testing.T) {
	for _, scenario := range []string{"expired", "switch"} {
		t.Run(scenario, func(t *testing.T) {
			l := browserLab(t)
			n := gatewayNode(t, l)
			g := newGateway(t, l.cert, n.Addr, l.sid, l.events)
			old := &gateway{addr: g.addr, sid: rand.Text()}
			expired := 1
			if scenario == "switch" {
				old = newGateway(t, l.cert, n.Addr, old.sid, l.events)
				expired = 0
				g.enableOAuth("grant", "")
			} else {
				g.enableOAuth("grant", old.sid)
			}
			old.seed(t, l.state)
			checkGatewaySession(t, l, g, n)
			assertChromeExited(t, l)
			if l.events.count("gateway", "expired") != expired || l.events.count("gateway", "discover") != 1 || l.events.count("gateway", "exchange") != 1 || l.events.count("gateway", "resume") != 0 || l.events.count("node", "tcp") != 1 {
				t.Fatal("expected a new authorization without reuse of the old session")
			}
		})
	}
}

func TestCLIOAuthFailure(t *testing.T) {
	for _, scenario := range []string{"deny", "invalid", "cancel", "timeout"} {
		t.Run(scenario, func(t *testing.T) {
			l := browserLab(t)
			n := gatewayNode(t, l)
			g := newGateway(t, l.cert, n.Addr, l.sid, l.events)
			// Leave room for a slow Chrome launch before testing the OAuth outcome.
			mode, limit := scenario, "40s"
			launchWait := 30 * time.Second
			if scenario == "cancel" || scenario == "timeout" {
				mode = "hold"
			}
			if scenario == "timeout" {
				limit = "5s"
				launchWait = 10 * time.Second
			}
			g.enableOAuth(mode, "")
			p := l.start(t, g.addr, "--login=browser", "--login-timeout="+limit)
			ctx, cancel := context.WithTimeout(t.Context(), launchWait)
			defer cancel()
			if !l.events.wait(ctx, "gateway", "authorize") {
				stage := "before-launch"
				if _, err := os.Stat(filepath.Join(l.dir, "chrome.pid")); err == nil {
					stage = "before-authorize"
				}
				l.events.add("browser", "startup-timeout", "", stage)
				t.Fatal("Chrome did not open the authorization URL")
			}
			if scenario == "cancel" {
				p.stop(t)
			} else {
				p.failed(t)
				if p.failureClass != scenario {
					t.Fatalf("authorization failure %q, want %q", p.failureClass, scenario)
				}
			}
			assertChromeExited(t, l)
			assertFree(t, l.http, l.socks)
			if l.events.count("gateway", "exchange") != 0 || l.events.count("gateway", "resources") != 0 || l.events.count("node", "probing") != 0 {
				t.Fatal("authorization failure reached the tunnel")
			}
		})
	}
}

func TestCLINodeFailover(t *testing.T) {
	for _, scenario := range []string{"backup", "all-down"} {
		t.Run(scenario, func(t *testing.T) {
			l := newLab(t)
			down := func(role string) string {
				ln := reserve(t)
				done := make(chan struct{})
				go func() {
					defer close(done)
					for {
						c, err := ln.Accept()
						if err != nil {
							return
						}
						l.events.add(role, "refused", "", "closed")
						c.Close()
					}
				}()
				t.Cleanup(func() { ln.Close(); <-done })
				return ln.Addr().String()
			}
			g := newGateway(t, l.cert, down("primary"), l.sid, l.events)
			g.seed(t, l.state)
			var backup string
			var n *node
			if scenario == "backup" {
				n = gatewayNode(t, l)
				backup = n.Addr
			} else {
				backup = down("backup")
			}
			g.mu.Lock()
			g.backup = backup
			g.mu.Unlock()
			if scenario == "backup" {
				checkGatewaySession(t, l, g, n)
				if l.events.count("node", "vip") != 1 || l.events.count("node", "tcp") != 1 {
					t.Fatal("backup node did not serve the tunnel")
				}
			} else {
				p := l.start(t, g.addr)
				p.failed(t)
				p.checkStop(t, "nodes-unavailable", "probe")
				if p.failureClass != "all-down" || l.events.count("backup", "refused") == 0 {
					t.Fatal("expected both node probes to fail")
				}
				assertFree(t, l.http, l.socks)
			}
			if l.events.count("primary", "refused") == 0 {
				t.Fatal("unavailable node not probed")
			}
		})
	}
}
