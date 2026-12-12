// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsCapacity      = 128
	dnsPerHost       = dnsCapacity / 4
	dnsPerConnection = dnsCapacity / 2
	dnsTCPBudget     = 3 * dnsCapacity / 4
)

type tunDNS struct {
	isCampusHost func(string) bool
	prefix       netip.Prefix
	slots        chan struct{}
	tcpSlots     chan struct{}
	lookup       func(context.Context, string) ([]netip.Addr, bool, error)

	// Reservation I/O must not block reverse lookup for established names.
	allocMu       sync.Mutex
	reserve       func(string) (netip.Addr, error)
	onDomainError func(error)
	mu            sync.Mutex
	next          netip.Addr
	pendingByHost map[string]int
	ipByHost      map[string]netip.Addr
	hostByIP      map[netip.Addr]string
}

func newTUNDNS(prefix netip.Prefix, lookup func(context.Context, string) ([]netip.Addr, bool, error)) *tunDNS {
	return &tunDNS{
		slots: make(chan struct{}, dnsCapacity),
		// Reserve a quarter of the shared budget for UDP even when several
		// TCP peers pipeline requests and stop reading their responses.
		tcpSlots: make(chan struct{}, dnsTCPBudget),
		prefix:   prefix, lookup: lookup, next: prefix.Addr().Next(),
		pendingByHost: make(map[string]int),
		ipByHost:      make(map[string]netip.Addr), hostByIP: make(map[netip.Addr]string),
	}
}

func (dns *tunDNS) domainIP(host string) netip.Addr {
	dns.allocMu.Lock()
	defer dns.allocMu.Unlock()
	if ip := dns.ipByHost[host]; ip.IsValid() {
		return ip
	}
	var ip netip.Addr
	if dns.reserve != nil {
		var err error
		ip, err = dns.reserve(host)
		if err != nil {
			if dns.onDomainError != nil {
				dns.onDomainError(err)
				dns.onDomainError = nil
			}
			return netip.Addr{}
		}
	} else {
		// Session-only mappings reserve network and broadcast addresses.
		if len(dns.ipByHost) >= 4096 || !dns.prefix.Contains(dns.next.Next()) {
			return netip.Addr{}
		}
		ip = dns.next
		dns.next = ip.Next()
	}
	dns.ipByHost[host] = ip
	dns.mu.Lock()
	dns.hostByIP[ip] = host
	dns.mu.Unlock()
	return ip
}

// Decode before handing off to a worker. The question owns its name, so
// the reader can reuse the wire buffer immediately.
func dnsReply(packet []byte) *dnsmessage.Message {
	var query dnsmessage.Message
	err := query.Unpack(packet)
	if len(packet) < 12 || query.Response {
		return nil
	}
	reply := &dnsmessage.Message{Header: dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode,
		RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
	}}
	switch {
	case err != nil || len(query.Questions) != 1:
		reply.RCode = dnsmessage.RCodeFormatError
	case query.OpCode != 0 || query.Questions[0].Class != dnsmessage.ClassINET:
		reply.RCode = dnsmessage.RCodeNotImplemented
	default:
		reply.Questions = query.Questions
	}
	return reply
}

func (dns *tunDNS) answer(ctx context.Context, reply *dnsmessage.Message, udp bool) []byte {
	if reply == nil {
		return nil
	}
	if len(reply.Questions) != 0 {
		question := reply.Questions[0]
		switch question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, reply, question)
		case dnsmessage.TypeAAAA: // IPv4-only attachment.
		default:
			reply.RCode = dnsmessage.RCodeNotImplemented
		}
	}
	return packDNS(reply, udp)
}
func packDNS(reply *dnsmessage.Message, udp bool) []byte {
	// Reserve the stream prefix before packing. DNS compression offsets
	// are relative to the message, excluding the prefix.
	prefix := 0
	if !udp {
		prefix = 2
	}
	data, err := reply.AppendPack(make([]byte, prefix, 514))
	if err != nil {
		return nil
	}
	if !udp {
		if len(data)-prefix > 65535 {
			return nil
		}
		binary.BigEndian.PutUint16(data, uint16(len(data)-prefix))
		return data
	}
	if len(data) > 512 {
		reply.Truncated = true
		reply.Answers = nil
		data, _ = reply.Pack()
	}
	return data
}

// DNSNegative preserves the wire result lost by net.DNSError.IsNotFound.
type DNSNegative struct {
	Code dnsmessage.RCode
	Err  error
}

func (e *DNSNegative) Error() string { return e.Err.Error() }
func (e *DNSNegative) Unwrap() error { return e.Err }

// Only return a negative answer when every attempted transport and server
// agrees. A timeout, authorization failure or conflicting reply is inconclusive.
func lookupRCode(err error) dnsmessage.RCode {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		errs := joined.Unwrap()
		if len(errs) == 0 {
			return dnsmessage.RCodeServerFailure
		}
		code := lookupRCode(errs[0])
		for _, child := range errs[1:] {
			if lookupRCode(child) != code {
				return dnsmessage.RCodeServerFailure
			}
		}
		return code
	}
	if negative, ok := err.(*DNSNegative); ok {
		return negative.Code
	}
	if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary {
		return dnsmessage.RCodeNameError
	}
	if cause := errors.Unwrap(err); cause != nil {
		return lookupRCode(cause)
	}
	return dnsmessage.RCodeServerFailure
}

func (dns *tunDNS) answerA(ctx context.Context, reply *dnsmessage.Message, question dnsmessage.Question) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(question.Name.String())), ".")
	// The resolver coalesces lookups, but each waiter holds a DNS slot.
	// Bound duplicates across both transports without caching failures.
	dns.mu.Lock()
	if dns.pendingByHost[host] >= dnsPerHost {
		dns.mu.Unlock()
		reply.RCode = dnsmessage.RCodeServerFailure
		return
	}
	dns.pendingByHost[host]++
	dns.mu.Unlock()
	defer func() {
		dns.mu.Lock()
		dns.pendingByHost[host]--
		if dns.pendingByHost[host] == 0 {
			delete(dns.pendingByHost, host)
		}
		dns.mu.Unlock()
	}()
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, domainResource, err := dns.lookup(queryCtx, host)
	if err != nil {
		reply.RCode = lookupRCode(err)
		return
	}

	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.Is4() {
			continue
		}
		ttl := uint32(30)
		if domainResource {
			ip = dns.domainIP(host)
			// The mapping belongs to this attachment. A cached answer must
			// not turn into a different host after the next connection.
			ttl = 0
		}
		if !ip.IsValid() || (!domainResource && dns.prefix.Contains(ip)) {
			reply.RCode = dnsmessage.RCodeServerFailure
			reply.Answers = nil
			return
		}
		reply.Answers = append(reply.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.AResource{A: ip.As4()},
		})
		if domainResource {
			return
		}
	}
}

// Acquire narrow limits first so blocked TCP readers cannot occupy UDP
// capacity. A nil per-connection limit denotes a datagram.
func (dns *tunDNS) start(ctx context.Context, workers *sync.WaitGroup, packet []byte, pending chan struct{}, send func([]byte)) {
	limits := []chan struct{}{dns.slots}
	if pending != nil {
		limits = []chan struct{}{pending, dns.tcpSlots, dns.slots}
	}
	release := func(held []chan struct{}) {
		for _, slot := range held {
			<-slot
		}
	}
	for i, slot := range limits {
		select {
		case slot <- struct{}{}:
		case <-ctx.Done():
			release(limits[:i])
			return
		}
	}
	reply := dnsReply(packet)
	workers.Go(func() {
		defer release(limits)
		send(dns.answer(ctx, reply, pending == nil))
	})
}

func (dns *tunDNS) serveUDP(ctx context.Context, conn net.PacketConn) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	packet := make([]byte, 65535)
	for ctx.Err() == nil {
		n, peer, err := conn.ReadFrom(packet)
		if err != nil {
			return
		}
		dns.start(ctx, &workers, packet[:n], nil, func(reply []byte) {
			if len(reply) != 0 && ctx.Err() == nil {
				_, _ = conn.WriteTo(reply, peer)
			}
		})
	}
}

func (dns *tunDNS) serveTCP(ctx context.Context, conn net.Conn) {
	const idle = 30 * time.Second
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	// Leave at least half of the shared query budget for other clients
	// when a single TCP peer pipelines requests without reading replies.
	pending := make(chan struct{}, dnsPerConnection)
	var writes sync.Mutex
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		cancel()
		workers.Wait()
		stop()
	}()
	send := func(reply []byte) {
		writes.Lock()
		defer writes.Unlock()
		if ctx.Err() != nil {
			return
		}
		if len(reply) == 0 {
			cancel()
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(idle))
		if n, err := conn.Write(reply); err != nil || n != len(reply) {
			cancel()
		}
	}

	packet := make([]byte, 65535)
	var frame [2]byte
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		if _, err := io.ReadFull(conn, frame[:]); err != nil {
			if err == io.EOF {
				// A peer may half-close before reading pending replies.
				workers.Wait()
			}
			return
		}
		n, err := io.ReadFull(conn, packet[:binary.BigEndian.Uint16(frame[:])])
		if err != nil {
			return
		}
		dns.start(ctx, &workers, packet[:n], pending, send)
	}
}

// IsNegativeAnswer reports a conclusive NXDOMAIN or NODATA response across
// every attempted server and transport.
func IsNegativeAnswer(err error) bool {
	code := lookupRCode(err)
	return code == dnsmessage.RCodeNameError || code == dnsmessage.RCodeSuccess
}
