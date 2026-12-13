// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e && tunvm

package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func requireVM(t *testing.T) {
	if _, err := os.Stat("/etc/hust-connect-test-vm"); err != nil || os.Getenv("HUST_CONNECT_E2E_TUN") != "1" || os.Geteuid() == 0 {
		t.Fatal("requires disposable TUN VM")
	}
}

func helperRunning(t *testing.T) bool {
	paths, err := filepath.Glob("/proc/[0-9]*/comm")
	if err != nil || len(paths) == 0 {
		t.Fatal("cannot inspect guest processes")
	}
	for _, path := range paths {
		name, err := os.ReadFile(path)
		// Linux comm may be truncated at 15 bytes.
		if err == nil && strings.HasPrefix(string(name), "hust-connect-tu") {
			return true
		}
	}
	return false
}

func TestCLITUN(t *testing.T) {
	requireVM(t)
	cmd := func(name string, args ...string) string {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v: %s", name, err, b)
		}
		return string(b)
	}
	routes := func() string {
		return cmd("ip", "-4", "route", "show", "table", "main") + cmd("ip", "-4", "rule", "show")
	}
	before := routes()
	domains := cmd("resolvectl", "domain")
	client := &http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	fetch := func(host, path, want string) {
		t.Helper()
		resp, err := client.Get("http://" + host + ":8080/" + path)
		if want == "" {
			if err == nil {
				resp.Body.Close()
				t.Fatalf("unexpected fallback for %s", host)
			}
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatalf("timeout for %s", host)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if err != nil || resp.StatusCode != 200 || string(data) != want+":/"+path {
			t.Fatalf("bad %s response %q: %v", host, data, err)
		}
	}
	for _, mode := range []string{"allow", "deny"} {
		l := newFixture(t)
		cfg := peerInfo(t, mode)
		l.peer = vmPeer
		l.ca = cfg.CA
		l.state = cfg.State
		fetch("192.0.2.10", mode+"-before", "direct")
		fetch("10.90.0.1", mode+"-private-before", "direct")
		p := l.start(t, cfg.Gateway, "--mode=tun")
		p.ready(t)
		ips, err := net.DefaultResolver.LookupNetIP(t.Context(), "ip4", "portal.campus.test")
		if err != nil || len(ips) != 1 || !netip.MustParsePrefix("198.19.224.0/20").Contains(ips[0]) {
			t.Fatalf("missing synthetic address: %v, %v", ips, err)
		}
		if !helperRunning(t) || !strings.Contains(cmd("ip", "route", "get", "192.0.2.10"), "husttun0") || !strings.Contains(cmd("resolvectl", "domain", "husttun0"), "portal.campus.test") {
			t.Fatal("missing routes or split DNS")
		}
		if mode == "allow" {
			fetch("portal.campus.test", "domain", "campus")
			fetch("192.0.2.10", "address", "campus")
		} else {
			fetch("192.0.2.10", "public", "direct")
			fetch("portal.campus.test", "synthetic", "")
			fetch("10.90.0.1", "private", "")
		}
		p.stop(t)
		if _, err := net.InterfaceByName("husttun0"); err == nil || helperRunning(t) || before != routes() || domains != cmd("resolvectl", "domain") {
			t.Fatal("TUN or DNS configuration remained")
		}
	}
	finishPeer(t)
}

const vmPeer = "10.77.0.2"

type peerConfig struct{ Gateway, CA, State string }

func signalPeer(t *testing.T, name string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := "/tmp/" + name
	if err := os.WriteFile(path+".new", data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

func peerInfo(t *testing.T, name string) peerConfig {
	deadline := time.Now().Add(75 * time.Second)
	for {
		data, err := os.ReadFile("/tmp/" + name)
		if err == nil {
			var c peerConfig
			if err = json.Unmarshal(data, &c); err != nil {
				t.Fatal(err)
			}
			return c
		}
		if !os.IsNotExist(err) || time.Now().After(deadline) {
			t.Fatal("peer unavailable", name, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func finishPeer(t *testing.T) {
	signalPeer(t, "stop", peerConfig{})
	peerInfo(t, "verified")
}

func TestTUNPeer(t *testing.T) {
	requireVM(t)
	l := newFixture(t)
	cert, ca := issueCertificate(t, l.dir, net.ParseIP(vmPeer))
	ln, err := net.Listen("tcp4", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	public := http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.events.add("direct", r.URL.Path, "", "hit")
		fmt.Fprint(w, "direct:"+r.URL.Path)
	})}
	go public.Serve(ln)
	defer public.Close()
	for _, mode := range []string{"allow", "deny"} {
		var handler http.Handler = campusHandler(l)
		if mode == "deny" {
			handler = nil
		}
		n := listenNode(t, vmPeer+":0", cert, l.sid, appID, mode == "deny", handler, func(e string) { l.events.add("node", e, "", "ok") })
		g := &gateway{node: n.Addr, sid: l.sid, events: l.events}
		g.setPolicy(`{"id":"private","nodeGroupId":"major","accessModel":"L3VPN","addressList":[{"protocol":"tcp","host":"10.90.0.1","port":"8080"}]}`, "")
		srv := httptest.NewUnstartedServer(g)
		srv.Listener.Close()
		srv.Listener, err = net.Listen("tcp4", vmPeer+":0")
		if err != nil {
			t.Fatal(err)
		}
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		g.addr = srv.Listener.Addr().String()
		srv.StartTLS()
		defer srv.Close()
		path := filepath.Join(l.dir, mode+".json")
		g.seed(t, path)
		signalPeer(t, mode, peerConfig{g.addr, ca, path})
	}
	peerInfo(t, "stop")
	if l.events.count("service", "hit") != 2 || l.events.count("node", "denied") < 3 || l.events.count("node", "node_error") != 0 || l.events.count("direct", "/public") != 1 || l.events.count("direct", "/synthetic")+l.events.count("direct", "/private") != 0 {
		t.Fatal("unexpected TUN routing")
	}
	signalPeer(t, "verified", peerConfig{})
}
