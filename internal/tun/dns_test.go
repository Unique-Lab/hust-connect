// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"golang.org/x/net/dns/dnsmessage"
)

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
				if err := dnsutil.WriteMessage(client, packet, udp); err != nil {
					t.Fatal(err)
				}
			}
			check := func(id uint16, code dnsmessage.RCode, answers int) {
				t.Helper()
				packet, err := dnsutil.ReadMessage(client, make([]byte, 512), udp)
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
			if err := dnsutil.WriteMessage(client, pressureQuery(t, campus+"."), false); err != nil {
				t.Fatal(err)
			}
			if err := client.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			packet, err := dnsutil.ReadMessage(client, make([]byte, 512), false)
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

func TestDNSFallbackSynthesizesMatchedDomainsAndBlocksForwardOnFailure(t *testing.T) {
	prefix := netip.MustParsePrefix("198.18.0.0/24")
	publicIP := netip.MustParseAddr("198.51.100.50")
	realIP := netip.MustParseAddr("192.0.2.50")

	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			udp := network == "udp"

			var mu sync.Mutex
			forwards := make(map[string]int)

			dns := newTUNDNS(prefix, func(_ context.Context, host string) ([]netip.Addr, bool, error) {
				switch host {
				case "plain.example", "sub.wild.example":
					return []netip.Addr{realIP}, true, nil
				case "broken.example":
					return nil, true, errors.New("gateway dns failed")
				default:
					t.Errorf("unexpected internal lookup for %s", host)
					return nil, false, errors.New("unexpected host")
				}
			})
			dns.isCampusHost = func(host string) bool {
				return host == "plain.example" || host == "sub.wild.example" || host == "broken.example"
			}

			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan struct{})
			go func() {
				defer close(done)
				dns.serveConn(ctx, network, server, func(context.Context) (net.Conn, error) {
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						pkt, err := dnsutil.ReadMessage(b, make([]byte, 512), udp)
						if err != nil {
							return
						}
						var req dnsmessage.Message
						if err := req.Unpack(pkt); err != nil {
							return
						}
						name := req.Questions[0].Name.String()
						mu.Lock()
						forwards[name]++
						mu.Unlock()
						resp := dnsmessage.Message{
							Header:    dnsmessage.Header{ID: req.ID, Response: true},
							Questions: req.Questions,
							Answers: []dnsmessage.Resource{{
								Header: dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
								Body:   &dnsmessage.AResource{A: publicIP.As4()},
							}},
						}
						wire, _ := resp.Pack()
						_ = dnsutil.WriteMessage(b, wire, udp)
					}()
					return a, nil
				})
			}()

			ask := func(id uint16, name string) dnsmessage.Message {
				t.Helper()
				msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{{
					Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
				}}}
				pkt, err := msg.Pack()
				if err != nil {
					t.Fatal(err)
				}
				if err := dnsutil.WriteMessage(client, pkt, udp); err != nil {
					t.Fatal(err)
				}
				replyWire, err := dnsutil.ReadMessage(client, make([]byte, 512), udp)
				if err != nil {
					t.Fatal(err)
				}
				var reply dnsmessage.Message
				if err := reply.Unpack(replyWire); err != nil {
					t.Fatal(err)
				}
				return reply
			}

			for i, host := range []string{"plain.example", "sub.wild.example"} {
				reply := ask(uint16(i+1), host)
				if reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
					t.Fatalf("%s: unexpected reply %+v", host, reply)
				}
				ip := netip.AddrFrom4(reply.Answers[0].Body.(*dnsmessage.AResource).A)
				if !prefix.Contains(ip) || reply.Answers[0].Header.TTL != 0 {
					t.Fatalf("%s: got ip=%s ttl=%d, want synthetic IP with TTL 0", host, ip, reply.Answers[0].Header.TTL)
				}
			}
			if fail := ask(3, "broken.example"); fail.RCode != dnsmessage.RCodeServerFailure || len(fail.Answers) != 0 {
				t.Fatalf("broken.example: got %+v, want SERVFAIL", fail)
			}
			if ext := ask(4, "ordinary.example.org"); ext.RCode != dnsmessage.RCodeSuccess || len(ext.Answers) != 1 || netip.AddrFrom4(ext.Answers[0].Body.(*dnsmessage.AResource).A) != publicIP {
				t.Fatalf("ordinary.example.org: got %+v, want %s", ext, publicIP)
			}

			cancel()
			<-done
			mu.Lock()
			defer mu.Unlock()
			for _, blocked := range []string{"plain.example.", "sub.wild.example.", "broken.example."} {
				if forwards[blocked] != 0 {
					t.Fatalf("%s forwarded %d times", blocked, forwards[blocked])
				}
			}
			if forwards["ordinary.example.org."] != 1 {
				t.Fatalf("ordinary.example.org. forwarded %d times, want 1", forwards["ordinary.example.org."])
			}
		})
	}
}

func TestTUNRealAnswerTTLRespectsRemainingValidity(t *testing.T) {
	prefix := netip.MustParsePrefix("198.18.0.0/24")
	realIP := netip.MustParseAddr("192.0.2.61")
	dns := newTUNDNS(prefix, nil)
	dns.lookupTTL = func(_ context.Context, host string) ([]netip.Addr, bool, time.Duration, error) {
		switch host {
		case "short.hust.edu.cn":
			return []netip.Addr{realIP}, false, 7 * time.Second, nil
		case "long.hust.edu.cn":
			return []netip.Addr{realIP}, false, 55 * time.Second, nil
		case "synth.example":
			return []netip.Addr{realIP}, true, 55 * time.Second, nil
		default:
			return []netip.Addr{realIP}, false, 0, nil
		}
	}
	for _, tc := range []struct {
		host    string
		wantTTL uint32
	}{
		{"short.hust.edu.cn", 7},
		{"long.hust.edu.cn", 30},
		{"synth.example", 0},
		{"zero.hust.edu.cn", 0},
	} {
		q := dnsResponse{
			header:      dnsmessage.Header{ID: 1, Response: true},
			question:    dnsmessage.Question{Name: dnsmessage.MustNewName(tc.host + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			hasQuestion: true,
		}
		replyWire := dns.answer(t.Context(), &q, tc.host, true)
		var reply dnsmessage.Message
		if err := reply.Unpack(replyWire); err != nil || len(reply.Answers) != 1 {
			t.Fatalf("%s: unpack err=%v reply=%+v", tc.host, err, reply)
		}
		if got := reply.Answers[0].Header.TTL; got != tc.wantTTL {
			t.Fatalf("%s: TTL=%d, want %d", tc.host, got, tc.wantTTL)
		}
	}
}
