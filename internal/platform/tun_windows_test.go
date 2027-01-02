// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package platform

import (
	"bytes"
	"crypto/rand"
	"golang.org/x/sys/windows"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestPipePackets(t *testing.T) {
	var b bytes.Buffer
	d := pipeDevice{conn: frameConn{r: &b, w: &b}}
	for _, s := range []string{"first", "second"} {
		if _, err := d.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"first", "second"} {
		p := make([]byte, 1400)
		n, err := d.Read(p)
		if err != nil || string(p[:n]) != s {
			t.Fatal(n, err)
		}
	}
	for _, p := range [][]byte{{0, 0}, {255, 255}, {0, 2, 1}} {
		if _, err := new(frameReader).read(bytes.NewReader(p), make([]byte, 1400)); err == nil {
			t.Fatal("accepted invalid packet")
		}
	}
}

func TestHelperRejectsInvalidConfig(t *testing.T) {
	name := pipePrefix + rand.Text()
	l, err := listenHelper(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	timer := time.AfterFunc(5*time.Second, func() { l.Close() })
	defer timer.Stop()
	done := make(chan error, 1)
	go func() { done <- RunWindowsHelper([]string{name, strconv.Itoa(os.Getpid())}) }()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var pid uint32
	if err = windows.GetNamedPipeClientProcessId(pipeHandle(c), &pid); err != nil || int(pid) != os.Getpid() {
		t.Fatal(pid, err)
	}
	if _, err = c.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err == nil || err == ErrTUNHelperProtocol {
		t.Fatal(err)
	}
}

func TestWindowsPolicy(t *testing.T) {
	for _, p := range []string{"0.0.0.0/0", "198.19.224.0/24", "::/0"} {
		if (tunnelConfig{Prefixes: []netip.Prefix{netip.MustParsePrefix(p)}, Domains: []string{"hust.edu.cn"}}).validate() == nil {
			t.Fatal(p)
		}
	}
}

func TestRouteConflict(t *testing.T) {
	want := map[netip.Prefix]bool{domainPrefix: true, netip.MustParsePrefix("10.12.0.0/16"): true}
	for _, s := range []string{"198.18.0.0/15", "198.19.255.254/32", "10.12.0.0/16", "10.0.0.0/8", "10.12.2.0/24"} {
		if !routeConflict(netip.MustParsePrefix(s), want) {
			t.Error("missed overlap", s)
		}
	}
	for _, s := range []string{"0.0.0.0/0", "10.13.0.0/16", "192.168.0.0/16"} {
		if routeConflict(netip.MustParsePrefix(s), want) {
			t.Error("false conflict", s)
		}
	}
}
