// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCLIPortConflict(t *testing.T) {
	l := newLab(t)
	gateway := reserve(t)
	l.release()
	held, err := net.Listen("tcp", l.http)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	p := l.start(t, gateway.Addr().String())
	p.failed(t)
	p.checkStop(t, "listen-failed", "listen")
	if !p.conflict {
		t.Fatal("missing port conflict")
	}
	assertFree(t, l.socks)
	if err := gateway.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c, err := gateway.Accept(); err == nil {
		c.Close()
		t.Fatal("gateway contacted with conflicting port")
	} else if e, ok := err.(net.Error); !ok || !e.Timeout() {
		t.Fatal(err)
	}
	c, err := net.DialTimeout("tcp", l.http, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if err := held.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	peer, err := held.Accept()
	if err != nil {
		t.Fatal(err)
	}
	peer.Close()
}

const portal = "http://portal.campus.test:8080"

func TestCLIProxyCampus(t *testing.T) {
	l := newLab(t)
	c, err := net.DialTimeout("tcp", "192.0.2.10:8080", time.Second)
	if err == nil {
		c.Close()
		t.Fatal("campus target directly reachable")
	}
	if !errors.Is(err, syscall.ENETUNREACH) {
		t.Fatalf("unexpected direct control: %v", err)
	}
	s := setup(t, l, false, campusHandler(l))
	p := s.connect(t)
	s.fetch(t, "/e01", 200)
	s.stop(t, p)
	p.checkStop(t, "stopped", "none")
	for _, private := range []string{l.sid, l.state, s.g.addr, s.n.Addr, "portal.campus.test"} {
		if strings.Contains(string(p.diag), private) {
			t.Fatal("private data in diagnostics")
		}
	}
	if l.events.count("node", "tcp") != 1 || l.events.count("service", "hit") != 1 || l.dns.count("portal.campus.test") != 0 {
		t.Fatal("expected one static campus tunnel without DNS")
	}
}

func TestCLITunnelDenied(t *testing.T) {
	l := newLab(t)
	s := setup(t, l, true, campusHandler(l))
	p := s.connect(t)
	s.fetch(t, "/e02", 502)
	s.stop(t, p)
	if l.events.count("node", "denied") == 0 || l.events.count("node", "tcp") != 0 || l.events.count("service", "hit") != 0 || l.dns.count("portal.campus.test") != 0 {
		t.Fatal("expected explicit tunnel rejection without fallback")
	}
}

func TestCLIResumeAfterStop(t *testing.T) {
	l := newLab(t)
	s := setup(t, l, false, campusHandler(l))
	for i := 1; i <= 2; i++ {
		p := s.connect(t)
		s.fetch(t, fmt.Sprintf("/e03-%d", i), 200)
		s.stop(t, p)
		if l.events.count("gateway", "resume") != i || l.events.count("service", "hit") != i {
			t.Fatal("session was not resumed exactly once per launch")
		}
	}
}

func TestCLIUntrustedGateway(t *testing.T) {
	l := newLab(t)
	s := setup(t, l, false, campusHandler(l))
	_, l.ca = issueCertificate(t, t.TempDir())
	p := l.start(t, s.g.addr)
	p.failed(t)
	if !p.untrusted || l.events.count("gateway", "resume") != 0 || l.events.count("node", "probing") != 0 {
		t.Fatal("expected CA rejection before session setup")
	}
	assertFree(t, l.http, l.socks)
}

type scenario struct {
	*lab
	g *gateway
	n *node
}

func setup(t *testing.T, l *lab, deny bool, h http.Handler) *scenario {
	n := startNode(t, l.cert, l.sid, appID, deny, h, func(event string) { l.events.add("node", event, "", "ok") })
	g := newGateway(t, l.cert, n.Addr, l.sid, l.events)
	g.seed(t, l.state)
	return &scenario{l, g, n}
}

func (s *scenario) connect(t *testing.T) *process {
	t.Helper()
	p := s.start(t, s.g.addr)
	p.ready(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if !s.events.wait(ctx, "node", "probe") || s.events.count("gateway", "resources") == 0 {
		t.Fatal("missing node probe or resources")
	}
	return p
}

func (s *scenario) fetch(t *testing.T, path string, status int) {
	t.Helper()
	c := proxyClient(s.http)
	defer c.CloseIdleConnections()
	r, err := c.Get(portal + path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil || r.StatusCode != status {
		t.Fatalf("HTTP %d want %d; read error %v", r.StatusCode, status, err)
	}
	if status == 200 && string(b) != "campus:"+path {
		t.Fatal("campus response marker mismatch")
	}
}

func (s *scenario) stop(t *testing.T, p *process) {
	t.Helper()
	p.stop(t)
	assertFree(t, s.http, s.socks)
	deadline := time.Now().Add(time.Second)
	for s.n.Active.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("node connections remain after shutdown")
		}
		time.Sleep(time.Millisecond)
	}
	if s.events.count("node", "node_error") != 0 {
		t.Fatal("unexpected node protocol error")
	}
}

// Inspect only after await so stdout is complete.
func (p *process) checkStop(t *testing.T, reason, stage string) {
	t.Helper()
	report := string(p.diag)
	if strings.Count(report, "stage=stopped ") != 1 || !strings.Contains(report, "stage=stopped reason="+reason+" online_ms=") || !strings.Contains(report, " failed_at="+stage+"\n") {
		t.Fatalf("expected terminal diagnostic reason=%s failed_at=%s", reason, stage)
	}
}
