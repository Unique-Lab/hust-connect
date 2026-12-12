// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type tunDNS struct {
	prefix       netip.Prefix
	isCampusHost func(string) bool
	lookup       func(context.Context, string) ([]net.IP, bool, error)

	mu       sync.Mutex
	active   int
	next     netip.Addr
	ipByHost map[string]netip.Addr
	hostByIP map[netip.Addr]string
}

func newTUNDNS(prefix netip.Prefix, isCampusHost func(string) bool, lookup func(context.Context, string) ([]net.IP, bool, error)) *tunDNS {
	return &tunDNS{
		prefix: prefix, isCampusHost: isCampusHost, lookup: lookup, next: prefix.Addr().Next(),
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

type forwardDNS func(context.Context) (net.Conn, error)

// Reuse full-size upstream read buffers. Copy only the received bytes.
var dnsBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

func exchangeDNS(ctx context.Context, dial forwardDNS, packet []byte, udp bool) []byte {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if writeDNS(conn, packet, udp) != nil {
		return nil
	}
	buf := dnsBuffers.Get().(*[65535]byte)
	defer dnsBuffers.Put(buf)
	data, err := readDNS(conn, buf[:], udp)
	if err != nil || len(data) < 12 || !bytes.Equal(data[:2], packet[:2]) || data[2]&0x80 == 0 {
		return nil
	}
	return bytes.Clone(data)
}

func (dns *tunDNS) answer(ctx context.Context, reply dnsmessage.Message, host string, udp bool, forward forwardDNS, packet []byte) []byte {
	if forward != nil {
		// Preserve the original flags, question, EDNS options and response.
		if data := exchangeDNS(ctx, forward, packet, udp); data != nil {
			return data
		}
		reply.RCode = dnsmessage.RCodeServerFailure
	} else {
		question := reply.Questions[0]
		switch question.Type {
		case dnsmessage.TypeA:
			dns.answerA(ctx, &reply, question, host)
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

func (dns *tunDNS) answerA(ctx context.Context, reply *dnsmessage.Message, question dnsmessage.Question, host string) {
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

func readDNS(conn net.Conn, buf []byte, udp bool) ([]byte, error) {
	if udp {
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	var frame [2]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(frame[:]))
	if n > len(buf) {
		return nil, io.ErrShortBuffer
	}
	_, err := io.ReadFull(conn, buf[:n])
	return buf[:n], err
}

func writeDNS(conn net.Conn, packet []byte, udp bool) error {
	if !udp {
		if len(packet) > 65535 {
			return io.ErrShortBuffer
		}
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	n, err := conn.Write(packet)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

// Reserve the last two slots on each connection and sixteen per TUN for
// campus lookups, even when public resolvers are unresponsive.
const (
	maxDNSPerConn = 16
	maxDNSPerTUN  = 128
)

func (dns *tunDNS) admit(active *int, campus bool) bool {
	perConn, total := maxDNSPerConn, maxDNSPerTUN
	if !campus {
		perConn -= 2
		total -= 16
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if *active >= perConn || dns.active >= total {
		return false
	}
	(*active)++
	dns.active++
	return true
}

func (dns *tunDNS) serve(ctx context.Context, network string, conn net.Conn, forward forwardDNS) {
	const idle = 30 * time.Second
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	var writes sync.Mutex
	var active int
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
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
		if len(reply) == 0 || writeDNS(conn, reply, udp) != nil {
			cancel()
		}
	}
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(idle))
		packet, err := readDNS(conn, buf, udp)
		if err != nil {
			if !udp && err == io.EOF {
				// TCP peers may finish sending before reading their replies.
				workers.Wait()
			}
			return
		}
		var query dnsmessage.Message
		err = query.Unpack(packet)
		if len(packet) < 12 || query.Response {
			if !udp {
				return
			}
			continue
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
			reply.Questions = query.Questions
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(query.Questions[0].Name.String())), ".")
			campus := dns.isCampusHost(host)
			if !dns.admit(&active, campus) {
				reply.RCode = dnsmessage.RCodeServerFailure
				break
			}
			// The next read reuses buf. Only a forwarded request needs the wire bytes.
			var wire []byte
			var dial forwardDNS
			if !campus && forward != nil {
				wire = bytes.Clone(packet)
				dial = forward
			}
			workers.Go(func() {
				defer func() {
					dns.mu.Lock()
					active--
					dns.active--
					dns.mu.Unlock()
				}()
				send(dns.answer(ctx, reply, host, udp, dial, wire))
			})
			continue
		}
		data, _ := reply.Pack()
		send(data)
	}
}
