// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestLookupRCode(t *testing.T) {
	missing := &DNSNegative{Code: dnsmessage.RCodeNameError, Err: &net.DNSError{IsNotFound: true}}
	for _, tc := range []struct {
		name string
		err  error
		want dnsmessage.RCode
	}{
		{"agreed", errors.Join(missing, missing), dnsmessage.RCodeNameError},
		{"timeout", context.DeadlineExceeded, dnsmessage.RCodeServerFailure},
		{"timeout and negative", errors.Join(missing, context.DeadlineExceeded), dnsmessage.RCodeServerFailure},
		{"unauthorized and negative", errors.Join(errors.New("not authorized"), missing), dnsmessage.RCodeServerFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := lookupRCode(fmt.Errorf("resolve via campus DNS: %w", tc.err)); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDNSCapacityReleasedOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{}, 2)
	dns := newTUNDNS(netip.MustParsePrefix("198.18.0.0/24"), func(ctx context.Context, _ string) ([]netip.Addr, bool, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, false, ctx.Err()
	})
	dns.slots = make(chan struct{}, 2)
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("slow.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	tcp := make(chan struct{}, 1)
	for _, pending := range []chan struct{}{nil, tcp} {
		dns.start(ctx, &workers, packet, pending, func([]byte) {})
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("lookup not started")
		}
	}
	if len(dns.slots) != cap(dns.slots) {
		t.Fatal("active queries missing from shared budget")
	}
	cancel()
	workers.Wait()
	if len(dns.slots)+len(dns.tcpSlots)+len(tcp) != 0 {
		t.Fatal("DNS budget leaked on cancellation")
	}
}

func TestCancelWhileWaitingForSharedDNSSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dns := newTUNDNS(netip.Prefix{}, nil)
		for range cap(dns.slots) {
			dns.slots <- struct{}{}
		}
		tcp := make(chan struct{}, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var workers sync.WaitGroup
		workers.Go(func() { dns.start(ctx, &workers, nil, tcp, func([]byte) { t.Error("unexpected DNS reply") }) })
		synctest.Wait()
		if len(tcp) != 1 || len(dns.tcpSlots) != 1 {
			t.Fatal("query not waiting for shared capacity")
		}
		cancel()
		workers.Wait()
		if len(tcp)+len(dns.tcpSlots) != 0 || len(dns.slots) != cap(dns.slots) {
			t.Fatal("cancellation did not release exactly the acquired slots")
		}
	})
}

func TestDNSBlockedPublicQueries(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			udp := network == "udp"
			const campus = "gcxl.hust.edu.cn"
			dns := newTUNDNS(netip.MustParsePrefix("198.18.0.0/20"),
				func(_ context.Context, host string) ([]netip.Addr, bool, error) {
					if host != campus {
						t.Errorf("unexpected local lookup %s", host)
					}
					return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, false, nil
				})
			dns.isCampusHost = func(name string) bool { return name == campus }
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan struct{})
			started := make(chan struct{}, maxDNSPerConn)
			go func() {
				defer close(done)
				dns.serveConn(ctx, network, server, func(ctx context.Context) (net.Conn, error) {
					started <- struct{}{}
					<-ctx.Done()
					return nil, ctx.Err()
				})
			}()
			send := func(id uint16, name string) {
				t.Helper()
				msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{
					Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
				}}}
				packet, err := msg.Pack()
				if err != nil {
					t.Fatal(err)
				}
				if err := writeDNS(client, packet, udp); err != nil {
					t.Fatal(err)
				}
			}
			check := func(id uint16, code dnsmessage.RCode, answers int) {
				t.Helper()
				packet, err := readDNS(client, make([]byte, 512), udp)
				if err != nil {
					t.Fatal(err)
				}
				var reply dnsmessage.Message
				if err := reply.Unpack(packet); err != nil || reply.ID != id || reply.RCode != code || len(reply.Answers) != answers {
					t.Fatalf("response %+v, error %v", reply, err)
				}
			}
			// All public slots remain blocked until the session is canceled.
			for i := range maxDNSPerConn - 2 {
				send(uint16(i), "example.org")
				select {
				case <-started:
				case <-ctx.Done():
					t.Fatal("public queries blocked each other")
				}
			}
			send(90, "example.org")
			check(90, dnsmessage.RCodeServerFailure, 0)
			send(91, campus)
			check(91, dnsmessage.RCodeSuccess, 1)
			cancel()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("DNS workers outlived the session")
			}
			if len(dns.slots)+len(dns.tcpSlots) != 0 {
				t.Fatalf("leaked %d slots", len(dns.slots)+len(dns.tcpSlots))
			}
		})
	}
}

func TestDNSServeConnTCPHalfClose(t *testing.T) {
	const campus = "campus.example"
	unexpectedDial := func(context.Context) (net.Conn, error) {
		t.Error("campus lookup forwarded")
		return nil, errors.New("unexpected upstream dial")
	}
	for name, forward := range map[string]forwardDNS{"local": nil, "fallback": unexpectedDial} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			dns := newTUNDNS(netip.Prefix{}, func(context.Context, string) ([]netip.Addr, bool, error) {
				return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, false, nil
			})
			dns.isCampusHost = func(host string) bool { return host == campus }
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			client, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				dns.serveConn(ctx, "tcp", server, forward)
			}()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if err := writeDNS(client, pressureQuery(t, campus+"."), false); err != nil {
				t.Fatal(err)
			}
			if err := client.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			packet, err := readDNS(client, make([]byte, 512), false)
			if err != nil {
				t.Fatal(err)
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(packet); err != nil || reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
				t.Fatalf("response %+v, error %v", reply, err)
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("serveConn did not drain after half-close")
			}
			if len(dns.slots)+len(dns.tcpSlots) != 0 {
				t.Fatal("leaked DNS slots")
			}
		})
	}
}

func TestDNSGlobalLimit(t *testing.T) {
	dns := newTUNDNS(netip.Prefix{}, nil)
	var flows [maxDNSPerTUN]int
	for i := range flows {
		if i >= maxDNSPerTUN-16 && dns.admit(&flows[i], false, true) {
			t.Fatal("public request consumed campus reserve")
		}
		if !dns.admit(&flows[i], i >= maxDNSPerTUN-16, true) {
			t.Fatalf("unexpected rejection at %d", i)
		}
	}
	var extra int
	if dns.admit(&extra, true, true) {
		t.Fatal("exceeded TUN budget")
	}
}
