// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func pressureQuery(t *testing.T, name string) []byte {
	t.Helper()
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDNSPressureSlowLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dns := newTUNDNS(netip.MustParsePrefix("198.18.0.0/24"), func(ctx context.Context, host string) ([]netip.Addr, bool, error) {
			if host == "busy.test" {
				<-ctx.Done()
				return nil, false, ctx.Err()
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, false, nil
		})
		queries := [][]byte{pressureQuery(t, "busy.test."), pressureQuery(t, "BUSY.test.")}
		var workers sync.WaitGroup
		replies := make(chan []byte, cap(dns.slots))
		tcp := make(chan struct{}, dnsPerConnection)
		for i := range cap(dns.slots) {
			var pending chan struct{}
			if i%3 == 0 {
				pending = tcp
			}
			dns.start(ctx, &workers, queries[i%2], pending, func(reply []byte) {
				if pending != nil {
					if len(reply) < 2 || int(binary.BigEndian.Uint16(reply)) != len(reply)-2 {
						t.Error("bad DNS TCP length")
					} else {
						reply = reply[2:]
					}
				}
				replies <- reply
			})
		}
		synctest.Wait()
		active := len(dns.slots)
		rejected := len(replies)
		start := time.Now()
		response := make(chan []byte, 1)
		dns.start(ctx, &workers, pressureQuery(t, "healthy.test."), nil, func(reply []byte) { response <- reply })
		var msg dnsmessage.Message
		if err := msg.Unpack(<-response); err != nil || len(msg.Answers) != 1 {
			t.Fatalf("healthy query: %v %v", msg, err)
		}
		wait := time.Since(start)
		if wait > time.Second {
			t.Errorf("unrelated UDP lookup waited %s", wait)
		}
		if rejected != 96 || active != 32 {
			t.Error("expected concurrent lookups and overflow responses")
		}
		workers.Wait()
		if len(replies) != cap(replies) {
			t.Fatal("missing replies")
		}
		for range cap(replies) {
			var reply dnsmessage.Message
			if err := reply.Unpack(<-replies); err != nil || reply.RCode != dnsmessage.RCodeServerFailure {
				t.Fatal("expected retryable failure", err, reply.RCode)
			}
		}
		t.Logf("slow in-flight=%d/%d healthy UDP wait=%v early failures=%d remaining=%d", active, cap(dns.slots), wait, rejected, len(dns.slots))
		if len(dns.pendingByHost) != 0 || active+rejected != cap(dns.slots) || len(dns.slots) != 0 {
			t.Fatal("missing queries or leaked slots")
		}
	})
}

func TestDNSPressureBlockedTCP(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dns := newTUNDNS(netip.MustParsePrefix("198.18.0.0/24"), func(context.Context, string) ([]netip.Addr, bool, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, false, nil
	})
	query := pressureQuery(t, "busy.test.")
	var workers sync.WaitGroup
	submitted := 0
	for range 2 {
		client, server := net.Pipe()
		defer client.Close()
		workers.Go(func() { dns.serveConn(ctx, "tcp", server, nil) })
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
		// The peer pipelines requests but never reads responses.
		if err := client.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		for range cap(dns.slots) + 1 {
			if _, err := client.Write(frame); err != nil {
				if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
					t.Fatal(err)
				}
				break
			}
			submitted++
		}
	}
	active := len(dns.slots)
	start := time.Now()
	probe, stop := context.WithTimeout(ctx, 250*time.Millisecond)
	defer stop()
	response := make(chan []byte, 1)
	dns.start(probe, &workers, pressureQuery(t, "healthy.test."), nil, func(reply []byte) { response <- reply })
	select {
	case reply := <-response:
		var msg dnsmessage.Message
		if err := msg.Unpack(reply); err != nil || len(msg.Answers) != 1 {
			t.Errorf("healthy query: %v %v", msg, err)
		}
	case <-probe.Done():
		t.Error("healthy UDP query waited for a blocked TCP reply")
	}
	wait := time.Since(start)
	cancelAt := time.Now()
	cancel()
	workers.Wait()
	t.Logf("TCP submitted=%d in-flight=%d/%d healthy UDP wait=%v cancellation=%v remaining=%d", submitted, active, cap(dns.slots), wait, time.Since(cancelAt), len(dns.slots))
	if active != cap(dns.tcpSlots) || len(dns.tcpSlots) != 0 || len(dns.slots) != 0 {
		t.Fatal("no load or leaked slots")
	}
}
