// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"context"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type dnsRecorder struct {
	mu      sync.Mutex
	hits    map[string]int
	answers map[string]netip.Addr
}

func (d *dnsRecorder) answer(name string, ip netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[canonical(name)] = ip
}

func canonical(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func (d *dnsRecorder) count(name string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.hits[canonical(name)]
}

func startDNS(t *testing.T) *dnsRecorder {
	d := &dnsRecorder{hits: make(map[string]int), answers: make(map[string]netip.Addr)}
	conn, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { conn.Close(); <-done })
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				t.Error("malformed DNS query")
				continue
			}
			q := m.Questions[0]
			name := canonical(q.Name.String())
			d.mu.Lock()
			d.hits[name]++
			ip := d.answers[name]
			d.mu.Unlock()
			m.Header = dnsmessage.Header{ID: m.ID, Response: true, RecursionAvailable: true, RecursionDesired: true}
			m.Additionals = nil
			if !ip.Is4() {
				m.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: ip.As4()}}}
			}
			b, err := m.Pack()
			if err != nil {
				t.Error(err)
				continue
			}
			conn.WriteTo(b, addr)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	resolver := net.Resolver{PreferGo: true}
	if _, err := resolver.LookupIP(ctx, "ip4", "control.test."); err == nil || d.count("control.test") == 0 {
		t.Fatal("DNS negative control missing")
	}
	return d
}
