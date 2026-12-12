// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSBlockedPublicQueries(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			udp := network == "udp"
			const campus = "gcxl.hust.edu.cn"
			dns := newTUNDNS(netip.MustParsePrefix("198.18.0.0/20"), func(name string) bool { return name == campus },
				func(_ context.Context, host string) ([]net.IP, bool, error) {
					if host != campus {
						t.Errorf("unexpected local lookup %s", host)
					}
					return []net.IP{net.IPv4(192, 0, 2, 1)}, false, nil
				})
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			_ = client.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan struct{})
			started := make(chan struct{}, maxDNSPerConn)
			go func() {
				defer close(done)
				dns.serve(ctx, network, server, func(ctx context.Context) (net.Conn, error) {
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
			if dns.active != 0 {
				t.Fatalf("leaked %d slots", dns.active)
			}
		})
	}
}

func TestDNSGlobalLimit(t *testing.T) {
	var dns tunDNS
	var flows [maxDNSPerTUN]int
	for i := range flows {
		if i >= maxDNSPerTUN-16 && dns.admit(&flows[i], false) {
			t.Fatal("public request consumed campus reserve")
		}
		if !dns.admit(&flows[i], i >= maxDNSPerTUN-16) {
			t.Fatalf("unexpected rejection at %d", i)
		}
	}
	var extra int
	if dns.admit(&extra, true) {
		t.Fatal("exceeded TUN budget")
	}
}
