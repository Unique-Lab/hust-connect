// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"golang.org/x/net/dns/dnsmessage"
)

type tunTestVPN struct {
	t                *testing.T
	campusIP, hostIP netip.Addr
}

func (v tunTestVPN) QueryDNS(_ context.Context, ip netip.Addr, route atrust.L3Route, query []byte) ([]byte, error) {
	if route.AppID != "campus-dns" || ip.String() != "202.114.0.131" {
		v.t.Errorf("unexpected tunnel UDP DNS query to %s via %+v", ip, route)
		return nil, errors.New("unexpected tunnel UDP DNS query")
	}
	conn := testDNSAnswers(v.campusIP)
	defer conn.Close()
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	var frame [2]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return nil, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(frame[:]))
	_, err := io.ReadFull(conn, resp)
	return resp, err
}

func (v tunTestVPN) DialTCP(_ context.Context, dest netip.AddrPort, route atrust.TCPRoute) (net.Conn, error) {
	if route.AppID == "denied-tcp" {
		return nil, atrust.ErrTCPTunnelConnectionNotAllowed
	}
	if route.AppID != "private" || route.Host != "private.example" || dest.String() != netip.AddrPortFrom(v.hostIP, 8443).String() {
		v.t.Errorf("unexpected tunnel TCP dial to %s via %+v", dest, route)
		return nil, errors.New("unexpected tunnel TCP dial")
	}
	return tunTestEcho("tunnel"), nil
}

func testPeer(reply func(net.Conn) []byte) net.Conn {
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		if data := reply(peer); data != nil {
			_, _ = peer.Write(data)
		}
	}()
	return client
}

func tunTestEcho(reply string) net.Conn {
	return testPeer(func(conn net.Conn) []byte {
		var request [5]byte
		if _, err := io.ReadFull(conn, request[:]); err != nil {
			return nil
		}
		return []byte(reply)
	})
}

func testDNSAnswers(ips ...netip.Addr) net.Conn {
	return testDNSPeer(func(_ net.Conn, msg *dnsmessage.Message) {
		q := msg.Questions[0]
		if q.Type != dnsmessage.TypeA {
			return
		}
		for _, ip := range ips {
			msg.Answers = append(msg.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 30},
				Body:   &dnsmessage.AResource{A: ip.As4()},
			})
		}
	})
}

// A net.Pipe uses stream framing even when it stands in for a UDP resolver.
func testDNSPeer(answer func(net.Conn, *dnsmessage.Message)) net.Conn {
	return testPeer(func(conn net.Conn) []byte {
		var length [2]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return nil
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return nil
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(query); err != nil || len(msg.Questions) != 1 {
			return nil
		}
		msg.Response, msg.RecursionAvailable = true, true
		answer(conn, &msg)
		data, err := msg.Pack()
		if err != nil {
			return nil
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	})
}
