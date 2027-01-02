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

type dnsARecord struct {
	addr [4]byte
	ttl  uint32
}

type dnsResponse struct {
	header      dnsmessage.Header
	question    dnsmessage.Question
	hasQuestion bool
	inlineA     [4]dnsARecord
	numInlineA  int
	extraA      []dnsARecord
}

func (r *dnsResponse) addA(addr [4]byte, ttl uint32) {
	rec := dnsARecord{addr: addr, ttl: ttl}
	if r.numInlineA < len(r.inlineA) {
		r.inlineA[r.numInlineA] = rec
		r.numInlineA++
		return
	}
	r.extraA = append(r.extraA, rec)
}

func (r *dnsResponse) clearAnswers() {
	r.numInlineA = 0
	r.extraA = r.extraA[:0]
}

// Decode before handing off to a worker. The question owns its name bytes, so
// the reader can reuse the wire buffer immediately.
func dnsReply(packet []byte) (dnsResponse, string, bool) {
	if len(packet) < 12 {
		return dnsResponse{}, "", false
	}
	var p dnsmessage.Parser
	header, err := p.Start(packet)
	if header.Response {
		return dnsResponse{}, "", false
	}
	reply := dnsResponse{header: dnsmessage.Header{
		ID: header.ID, Response: true, OpCode: header.OpCode,
		RecursionDesired: header.RecursionDesired, RecursionAvailable: true,
	}}
	if err != nil {
		reply.header.RCode = dnsmessage.RCodeFormatError
		return reply, "", true
	}
	q, err := p.Question()
	if err != nil {
		reply.header.RCode = dnsmessage.RCodeFormatError
		return reply, "", true
	}
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		reply.header.RCode = dnsmessage.RCodeFormatError
		return reply, "", true
	}
	if err := p.SkipAllAnswers(); err != nil {
		reply.header.RCode = dnsmessage.RCodeFormatError
		return reply, "", true
	}
	if err := p.SkipAllAuthorities(); err != nil {
		reply.header.RCode = dnsmessage.RCodeFormatError
		return reply, "", true
	}
	if err := p.SkipAllAdditionals(); err != nil {
		reply.header.RCode = dnsmessage.RCodeFormatError
		return reply, "", true
	}
	if header.OpCode != 0 || q.Class != dnsmessage.ClassINET {
		reply.header.RCode = dnsmessage.RCodeNotImplemented
		return reply, "", true
	}
	reply.question = q
	reply.hasQuestion = true
	return reply, dnsutil.NormalizeHostname(q.Name.String()), true
}

func (dns *tunDNS) answer(ctx context.Context, reply *dnsResponse, host string, udp bool) []byte {
	if reply == nil {
		return nil
	}
	if reply.hasQuestion {
		switch reply.question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, reply, host)
		case dnsmessage.TypeAAAA: // IPv4-only attachment.
		default:
			reply.header.RCode = dnsmessage.RCodeNotImplemented
		}
	}
	return packDNS(reply, udp)
}

func (dns *tunDNS) answerUDPMessage(ctx context.Context, reply *dnsResponse, host string) *dnsResponse {
	if reply == nil {
		return nil
	}
	if reply.hasQuestion {
		switch reply.question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, reply, host)
		case dnsmessage.TypeAAAA: // IPv4-only attachment.
		default:
			reply.header.RCode = dnsmessage.RCodeNotImplemented
		}
	}
	return reply
}

func buildDNSInto(dst []byte, reply *dnsResponse, includeAnswers bool) ([]byte, error) {
	b := dnsmessage.NewBuilder(dst, reply.header)
	if reply.hasQuestion {
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		if err := b.Question(reply.question); err != nil {
			return nil, err
		}
	}
	if includeAnswers && reply.numInlineA > 0 {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		hdr := dnsmessage.ResourceHeader{Name: reply.question.Name, Class: dnsmessage.ClassINET}
		for i := range reply.numInlineA {
			rec := reply.inlineA[i]
			hdr.TTL = rec.ttl
			if err := b.AResource(hdr, dnsmessage.AResource{A: rec.addr}); err != nil {
				return nil, err
			}
		}
		for _, rec := range reply.extraA {
			hdr.TTL = rec.ttl
			if err := b.AResource(hdr, dnsmessage.AResource{A: rec.addr}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish()
}

func packDNSInto(dst []byte, reply *dnsResponse, udp bool) []byte {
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
	msg, err := buildDNSInto(dst[prefix:], reply, true)
	if err != nil {
		return nil
	}
	if !udp {
		if len(msg) > 65535 {
			return nil
		}
		if cap(dst) < prefix+len(msg) {
			out := make([]byte, prefix+len(msg))
			binary.BigEndian.PutUint16(out, uint16(len(msg)))
			copy(out[prefix:], msg)
			return out
		}
		data := dst[:prefix+len(msg)]
		binary.BigEndian.PutUint16(data, uint16(len(msg)))
		return data
	}
	if len(msg) > 512 {
		reply.header.Truncated = true
		reply.clearAnswers()
		msg, err = buildDNSInto(dst[:0], reply, false)
		if err != nil {
			return nil
		}
	}
	return msg
}

func packDNS(reply *dnsResponse, udp bool) []byte {
	return packDNSInto(nil, reply, udp)
}

func (dns *tunDNS) answerA(ctx context.Context, reply *dnsResponse, host string) {
	// The resolver coalesces lookups, but each waiter holds a DNS slot.
	// Bound duplicates across both transports without caching failures.
	dns.mu.Lock()
	if dns.pendingByHost[host] >= dnsPerHost {
		dns.mu.Unlock()
		reply.header.RCode = dnsmessage.RCodeServerFailure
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
		reply.header.RCode = dnsutil.LookupRCode(err)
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
			reply.header.RCode = dnsmessage.RCodeServerFailure
			reply.clearAnswers()
			return
		}
		reply.addA(ip.As4(), ttl)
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
	reply, host, ok := dnsReply(packet)
	workers.Go(func() {
		defer limits.release()
		if !ok {
			send(nil)
			return
		}
		send(dns.answer(ctx, &reply, host, pending == nil))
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
