// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"golang.org/x/net/dns/dnsmessage"
)

type forwardDNS func(context.Context) (net.Conn, error)

// Reserve the last two slots on each connection and sixteen per TUN for
// campus lookups, even when public resolvers are unresponsive.
const (
	maxDNSPerConn = 16
	maxDNSPerTUN  = dnsCapacity
)

func (dns *tunDNS) admit(active *int, campus, udp bool) bool {
	perConn, total := maxDNSPerConn, maxDNSPerTUN
	if !campus {
		perConn -= 2
		total -= 16
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if *active >= perConn || len(dns.slots) >= total {
		return false
	}
	if !udp && !campus && len(dns.tcpSlots) >= dnsTCPBudget-16 {
		return false
	}
	if !dns.limits(udp, nil).acquire(nil) {
		return false
	}
	(*active)++
	return true
}

// A nil forward serves the TUN's own DNS socket; fallback resolvers pass
// their upstream dialer and keep nonblocking admission with campus reserves.
func (dns *tunDNS) serveConn(ctx context.Context, network string, conn net.Conn, forward forwardDNS) {
	const idle = 30 * time.Second
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	var writes sync.Mutex
	var active int
	var pending chan struct{}
	if forward == nil {
		// Leave at least half of the shared query budget for other clients
		// when a single TCP peer pipelines requests without reading replies.
		pending = make(chan struct{}, dnsPerConnection)
	}
	stop := closeOnCancel(ctx, conn)
	defer func() {
		cancel()
		workers.Wait()
		stop()
	}()
	udp := network == "udp"
	send := func(reply []byte) {
		writes.Lock()
		defer writes.Unlock()
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(idle))
		if len(reply) == 0 {
			cancel()
			return
		}
		if n, err := conn.Write(reply); err != nil || n != len(reply) {
			cancel()
		}
	}
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		packet, err := dnsutil.ReadMessage(conn, buf, udp)
		if err != nil {
			if !udp && err == io.EOF {
				// TCP peers may half-close before reading pending replies.
				workers.Wait()
			}
			return
		}
		if forward == nil {
			dns.start(ctx, &workers, packet, pending, send)
			continue
		}
		reply, host, ok := dnsReply(packet)
		if !ok {
			if !udp {
				return
			}
			continue
		}
		if !reply.hasQuestion {
			send(packDNS(&reply, udp))
			continue
		}
		campus := dns.isCampusHost(host)
		if !dns.admit(&active, campus, udp) {
			reply.header.RCode = dnsmessage.RCodeServerFailure
			send(packDNS(&reply, udp))
			continue
		}
		// The next read reuses buf. Only a forwarded request needs the wire bytes.
		var wire []byte
		if !campus {
			wire = bytes.Clone(packet)
		}
		workers.Go(func() {
			defer func() {
				dns.mu.Lock()
				active--
				dns.limits(udp, nil).release()
				dns.mu.Unlock()
			}()
			if campus {
				send(dns.answer(ctx, &reply, host, udp))
				return
			}
			data, err := dnsutil.Forward(ctx, forward, wire, udp)
			if err != nil {
				reply.header.RCode = dnsmessage.RCodeServerFailure
				send(packDNS(&reply, udp))
				return
			}
			send(data)
		})
	}
}
