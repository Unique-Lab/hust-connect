// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/policy"
	"golang.org/x/net/dns/dnsmessage"
)

type tunDNS struct {
	prefix netip.Prefix
	lookup func(context.Context, string) ([]net.IP, bool, error)

	mu       sync.Mutex
	next     netip.Addr
	ipByHost map[string]netip.Addr
	hostByIP map[netip.Addr]string
}

func newTUNDNS(prefix netip.Prefix, lookup func(context.Context, string) ([]net.IP, bool, error)) *tunDNS {
	return &tunDNS{
		prefix: prefix, lookup: lookup, next: prefix.Addr().Next(),
		ipByHost: make(map[string]netip.Addr), hostByIP: make(map[netip.Addr]string),
	}
}

func (dns *tunDNS) domainIP(host string) netip.Addr {
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if ip := dns.ipByHost[host]; ip.IsValid() {
		return ip
	}
	// Keep the mapping for the attachment lifetime so stale answers cannot
	// become a different hostname. Reserve the network and broadcast addresses.
	if len(dns.ipByHost) >= 4096 || !dns.prefix.Contains(dns.next.Next()) {
		return netip.Addr{}
	}
	ip := dns.next
	dns.next = ip.Next()
	dns.ipByHost[host], dns.hostByIP[ip] = ip, host
	return ip
}

func (dns *tunDNS) answer(ctx context.Context, packet []byte, udp bool) []byte {
	var query dnsmessage.Message
	err := query.Unpack(packet)
	if len(packet) < 12 || query.Response {
		return nil
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode,
		RecursionDesired: query.RecursionDesired, RecursionAvailable: true,
	}}
	switch {
	case err != nil || len(query.Questions) != 1:
		reply.RCode = dnsmessage.RCodeFormatError
	case query.OpCode != 0 || query.Questions[0].Class != dnsmessage.ClassINET:
		reply.RCode = dnsmessage.RCodeNotImplemented
	default:
		question := query.Questions[0]
		reply.Questions = query.Questions
		switch question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, &reply, question)
		case dnsmessage.TypeAAAA:
			// This attachment only carries IPv4.
		default:
			reply.RCode = dnsmessage.RCodeNotImplemented
		}
	}
	data, err := reply.Pack()
	if err != nil {
		return nil
	}
	if udp && len(data) > 512 {
		reply.Truncated = true
		reply.Answers = nil
		data, _ = reply.Pack()
	}
	return data
}

func (dns *tunDNS) answerA(ctx context.Context, reply *dnsmessage.Message, question dnsmessage.Question) {
	host := policy.NormalizeHostname(question.Name.String())
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, domainResource, err := dns.lookup(queryCtx, host)
	if err != nil {
		reply.RCode = dnsmessage.RCodeServerFailure
		if notFound, ok := err.(*net.DNSError); ok && notFound.IsNotFound {
			reply.RCode = dnsmessage.RCodeNameError
		}
		return
	}

	for _, ip := range ips {
		ip, ok := netip.AddrFromSlice(ip)
		if !ok || !ip.Unmap().Is4() {
			continue
		}
		ip = ip.Unmap()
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

func (dns *tunDNS) serve(ctx context.Context, network string, conn net.Conn) {
	const idle = 30 * time.Second
	packet := make([]byte, 65535)
	var frame [2]byte
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		var n int
		var err error
		if network == "udp" {
			n, err = conn.Read(packet)
		} else {
			if _, err := io.ReadFull(conn, frame[:]); err != nil {
				return
			}
			n, err = io.ReadFull(conn, packet[:binary.BigEndian.Uint16(frame[:])])
		}
		if err != nil {
			return
		}
		reply := dns.answer(ctx, packet[:n], network == "udp")
		if len(reply) == 0 {
			if network == "tcp" {
				return
			}
			continue
		}
		_ = conn.SetWriteDeadline(time.Now().Add(idle))
		if network == "tcp" {
			if len(reply) > 65535 {
				return
			}
			binary.BigEndian.PutUint16(frame[:], uint16(len(reply)))
			reply = append(frame[:], reply...)
		}
		if written, err := conn.Write(reply); err != nil || written != len(reply) {
			return
		}
	}
}
