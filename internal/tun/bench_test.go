//go:build linux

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

func makeBenchDNSQuery(b *testing.B, name string, qtype dnsmessage.Type) []byte {
	b.Helper()
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		b.Fatalf("pack query: %v", err)
	}
	return wire
}

func BenchmarkReflectTCP(b *testing.B) {
	local := net.IPv4(198, 19, 0, 1).To4()
	remote := net.IPv4(198, 19, 0, 10).To4()
	fwd := makeTestTCPPacket(local, remote, 54321, 443)
	rev := makeTestTCPPacket(local, remote, 40001, 54321)

	b.Run("Forward", func(b *testing.B) {
		pkt := append([]byte(nil), fwd...)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if !reflectTCP(pkt, local, remote, 443, 40001) {
				b.Fatal("reflectTCP forward failed")
			}
			// Reverse next iteration by swapping back.
			copy(pkt, fwd)
		}
	})

	b.Run("Bidirectional", func(b *testing.B) {
		pFwd := append([]byte(nil), fwd...)
		pRev := append([]byte(nil), rev...)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			if !reflectTCP(pFwd, local, remote, 443, 40001) {
				b.Fatal("reflectTCP forward failed")
			}
			if !reflectTCP(pRev, local, remote, 443, 40001) {
				b.Fatal("reflectTCP reverse failed")
			}
			copy(pFwd, fwd)
			copy(pRev, rev)
		}
	})
}

func BenchmarkDNSUnpackPack(b *testing.B) {
	query := makeBenchDNSQuery(b, "www.example.edu.", dnsmessage.TypeA)

	b.Run("UnpackOnly", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, host, ok := dnsReply(query)
			if !ok || host == "" {
				b.Fatal("unexpected nil reply or empty host")
			}
		}
	})

	b.Run("UnpackAndPackInto", func(b *testing.B) {
		dst := make([]byte, 0, 514)
		b.ReportAllocs()
		for b.Loop() {
			reply, host, ok := dnsReply(query)
			if !ok || host == "" {
				b.Fatal("unexpected nil reply or empty host")
			}
			out := packDNSInto(dst, &reply, true)
			if len(out) == 0 {
				b.Fatal("empty packed reply")
			}
		}
	})

	b.Run("UnpackAndPackAlloc", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			reply, host, ok := dnsReply(query)
			if !ok || host == "" {
				b.Fatal("unexpected nil reply or empty host")
			}
			out := packDNS(&reply, true)
			if len(out) == 0 {
				b.Fatal("empty packed reply")
			}
		}
	})
}

func BenchmarkDNSAnswerCached(b *testing.B) {
	query := makeBenchDNSQuery(b, "portal.example.edu.", dnsmessage.TypeA)
	answerIP := netip.MustParseAddr("192.0.2.10")
	resolver := newTUNDNS(netip.MustParsePrefix("198.19.0.0/16"), nil)
	resolver.lookupTTL = func(context.Context, string) ([]netip.Addr, bool, time.Duration, error) {
		return []netip.Addr{answerIP}, false, 30 * time.Second, nil
	}
	ctx := b.Context()

	b.Run("UDP_PackInto", func(b *testing.B) {
		dst := make([]byte, 0, 514)
		b.ReportAllocs()
		for b.Loop() {
			reply, host, ok := dnsReply(query)
			if !ok {
				b.Fatal("unexpected invalid query")
			}
			msg := resolver.answerUDPMessage(ctx, &reply, host)
			out := packDNSInto(dst, msg, true)
			if len(out) == 0 {
				b.Fatal("empty UDP answer")
			}
		}
	})

	b.Run("UDP_Alloc", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			reply, host, ok := dnsReply(query)
			if !ok {
				b.Fatal("unexpected invalid query")
			}
			out := resolver.answer(ctx, &reply, host, true)
			if len(out) == 0 {
				b.Fatal("empty UDP answer")
			}
		}
	})

	b.Run("TCP_Alloc", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			reply, host, ok := dnsReply(query)
			if !ok {
				b.Fatal("unexpected invalid query")
			}
			out := resolver.answer(ctx, &reply, host, false)
			if len(out) <= 2 {
				b.Fatal("empty TCP answer")
			}
		}
	})
}

func BenchmarkDNSEdgeCases(b *testing.B) {
	truncated := makeBenchDNSQuery(b, "short.example.edu.", dnsmessage.TypeA)[:16]
	manyIPs := make([]netip.Addr, 32)
	for i := range manyIPs {
		manyIPs[i] = netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
	}
	query := makeBenchDNSQuery(b, "many.example.edu.", dnsmessage.TypeA)
	resolver := newTUNDNS(netip.MustParsePrefix("198.19.0.0/16"), nil)
	resolver.lookupTTL = func(context.Context, string) ([]netip.Addr, bool, time.Duration, error) {
		return manyIPs, false, 30 * time.Second, nil
	}
	ctx := b.Context()

	b.Run("TruncatedQuery", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			reply, _, ok := dnsReply(truncated)
			if !ok || reply.header.RCode != dnsmessage.RCodeFormatError {
				b.Fatal("expected format error reply")
			}
		}
	})

	b.Run("OversizedUDPReplyTruncates", func(b *testing.B) {
		dst := make([]byte, 0, 514)
		b.ReportAllocs()
		for b.Loop() {
			reply, host, ok := dnsReply(query)
			if !ok {
				b.Fatal("unexpected invalid query")
			}
			msg := resolver.answerUDPMessage(ctx, &reply, host)
			out := packDNSInto(dst, msg, true)
			if len(out) == 0 || !msg.header.Truncated {
				b.Fatal("expected truncated UDP reply")
			}
		}
	})
}

func BenchmarkDNSParserBuilderStages(b *testing.B) {
	query := makeBenchDNSQuery(b, "www.example.edu.", dnsmessage.TypeA)
	answerIP := [4]byte{192, 0, 2, 10}

	b.Run("ParserOnly_Question", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var p dnsmessage.Parser
			h, err := p.Start(query)
			if err != nil || h.Response {
				b.Fatal(err)
			}
			q, err := p.Question()
			if err != nil || q.Class != dnsmessage.ClassINET {
				b.Fatal(err)
			}
			if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
				b.Fatal("expected single question")
			}
			if err := p.SkipAllAnswers(); err != nil {
				b.Fatal(err)
			}
			if err := p.SkipAllAuthorities(); err != nil {
				b.Fatal(err)
			}
			if err := p.SkipAllAdditionals(); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("ParserAndBuilder_NoCompress", func(b *testing.B) {
		dst := make([]byte, 0, 514)
		b.ReportAllocs()
		for b.Loop() {
			var p dnsmessage.Parser
			h, err := p.Start(query)
			if err != nil || h.Response {
				b.Fatal(err)
			}
			q, err := p.Question()
			if err != nil {
				b.Fatal(err)
			}
			builder := dnsmessage.NewBuilder(dst[:0], dnsmessage.Header{
				ID: h.ID, Response: true, OpCode: h.OpCode,
				RecursionDesired: h.RecursionDesired, RecursionAvailable: true,
			})
			if err := builder.StartQuestions(); err != nil {
				b.Fatal(err)
			}
			if err := builder.Question(q); err != nil {
				b.Fatal(err)
			}
			out, err := builder.Finish()
			if err != nil || len(out) == 0 {
				b.Fatal(err)
			}
		}
	})

	b.Run("ParserAndBuilder_WithAnswerA", func(b *testing.B) {
		dst := make([]byte, 0, 514)
		b.ReportAllocs()
		for b.Loop() {
			var p dnsmessage.Parser
			h, err := p.Start(query)
			if err != nil || h.Response {
				b.Fatal(err)
			}
			q, err := p.Question()
			if err != nil {
				b.Fatal(err)
			}
			builder := dnsmessage.NewBuilder(dst[:0], dnsmessage.Header{
				ID: h.ID, Response: true, OpCode: h.OpCode,
				RecursionDesired: h.RecursionDesired, RecursionAvailable: true,
			})
			if err := builder.StartQuestions(); err != nil {
				b.Fatal(err)
			}
			if err := builder.Question(q); err != nil {
				b.Fatal(err)
			}
			if err := builder.StartAnswers(); err != nil {
				b.Fatal(err)
			}
			if err := builder.AResource(
				dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30},
				dnsmessage.AResource{A: answerIP},
			); err != nil {
				b.Fatal(err)
			}
			out, err := builder.Finish()
			if err != nil || len(out) == 0 {
				b.Fatal(err)
			}
		}
	})
}
