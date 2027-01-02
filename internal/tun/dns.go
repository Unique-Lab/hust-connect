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
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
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
	lookupTTL    func(context.Context, string) ([]netip.Addr, bool, time.Duration, error)
	forwardUDP   func(context.Context, netip.Addr) (net.Conn, error)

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
func dnsReply(packet []byte) (*dnsmessage.Message, string) {
	var query dnsmessage.Message
	err := query.Unpack(packet)
	if len(packet) < 12 || query.Response {
		return nil, ""
	}
	reply := &dnsmessage.Message{Header: dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode,
		RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
	}}
	host := ""
	switch {
	case err != nil || len(query.Questions) != 1:
		reply.RCode = dnsmessage.RCodeFormatError
	case query.OpCode != 0 || query.Questions[0].Class != dnsmessage.ClassINET:
		reply.RCode = dnsmessage.RCodeNotImplemented
	default:
		reply.Questions = query.Questions
		host = dnsutil.NormalizeHostname(query.Questions[0].Name.String())
	}
	return reply, host
}

func (dns *tunDNS) answer(ctx context.Context, reply *dnsmessage.Message, host string, udp bool) []byte {
	if reply == nil {
		return nil
	}
	if len(reply.Questions) != 0 {
		question := reply.Questions[0]
		switch question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, reply, question, host)
		case dnsmessage.TypeAAAA: // IPv4-only attachment.
		default:
			reply.RCode = dnsmessage.RCodeNotImplemented
		}
	}
	return packDNS(reply, udp)
}

func (dns *tunDNS) answerUDPMessage(ctx context.Context, reply *dnsmessage.Message, host string) *dnsmessage.Message {
	if reply == nil {
		return nil
	}
	if len(reply.Questions) != 0 {
		question := reply.Questions[0]
		switch question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, reply, question, host)
		case dnsmessage.TypeAAAA: // IPv4-only attachment.
		default:
			reply.RCode = dnsmessage.RCodeNotImplemented
		}
	}
	return reply
}

func packDNSInto(dst []byte, reply *dnsmessage.Message, udp bool) []byte {
	// Reserve the stream prefix before packing. DNS compression offsets
	// are relative to the message, excluding the prefix.
	prefix := 0
	if !udp {
		prefix = 2
	}
	if dst == nil {
		dst = make([]byte, prefix, 514)
	} else {
		dst = dst[:prefix]
	}
	data, err := reply.AppendPack(dst)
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
		data, err = reply.AppendPack(dst[:0])
		if err != nil {
			return nil
		}
	}
	return data
}

func packDNS(reply *dnsmessage.Message, udp bool) []byte {
	return packDNSInto(nil, reply, udp)
}

func (dns *tunDNS) answerA(ctx context.Context, reply *dnsmessage.Message, question dnsmessage.Question, host string) {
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
	var (
		ips            []netip.Addr
		domainResource bool
		remaining      time.Duration
		hasTTL         bool
		err            error
	)
	if dns.lookupTTL != nil {
		ips, domainResource, remaining, err = dns.lookupTTL(queryCtx, host)
		hasTTL = true
	} else {
		ips, domainResource, err = dns.lookup(queryCtx, host)
	}
	if err != nil {
		reply.RCode = dnsutil.LookupRCode(err)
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
		} else if hasTTL {
			secs := uint32(max(0, remaining) / time.Second)
			ttl = min(ttl, secs)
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

type dnsLimits []chan struct{}

func (dns *tunDNS) limits(udp bool, pending chan struct{}) dnsLimits {
	if udp {
		return dnsLimits{dns.slots}
	}
	if pending == nil {
		return dnsLimits{dns.tcpSlots, dns.slots}
	}
	return dnsLimits{pending, dns.tcpSlots, dns.slots}
}

// Acquire narrow limits first. A nil cancellation channel requests immediate admission.
func (limits dnsLimits) acquire(done <-chan struct{}) bool {
	for i, slot := range limits {
		if done == nil {
			select {
			case slot <- struct{}{}:
				continue
			default:
			}
		} else {
			select {
			case slot <- struct{}{}:
				continue
			case <-done:
			}
		}
		limits[:i].release()
		return false
	}
	return true
}

func (limits dnsLimits) release() {
	for _, slot := range limits {
		<-slot
	}
}

func (dns *tunDNS) start(ctx context.Context, workers *sync.WaitGroup, packet []byte, pending chan struct{}, send func([]byte)) {
	limits := dns.limits(pending == nil, pending)
	if !limits.acquire(ctx.Done()) {
		return
	}
	reply, host := dnsReply(packet)
	workers.Go(func() {
		defer limits.release()
		send(dns.answer(ctx, reply, host, pending == nil))
	})
}

func (dns *tunDNS) serveUDP(ctx context.Context, conn net.PacketConn) {
	defer closeOnCancel(ctx, conn)()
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
