// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// The peer has no host NIC. Even the two fixed campus DNS addresses
// exist only on the channel linked to an authenticated TLS stream.
type virtualCampus struct {
	http.Handler
	sid, host, mode string
	record          func(string)
}

const (
	primaryDNS   = "202.114.0.131"
	secondaryDNS = "202.114.0.242"
	gatewayDNS   = "192.0.2.53"
	serviceIP    = "192.0.2.20"
)

type l3Flow struct {
	Atype, Protocol   int
	SrcAddr, DestAddr string
	SrcPort, DestPort uint16
}

func (v *virtualCampus) authorize(payload []byte) (l3Flow, string, []byte, error) {
	var req struct {
		SID, AppID    string
		ConntrackHash uint64
		IP            l3Flow
	}
	err := json.Unmarshal(payload, &req)
	f := req.IP
	dns := (f.DestAddr == primaryDNS || f.DestAddr == secondaryDNS || f.DestAddr == gatewayDNS) && f.DestPort == 53 && f.Protocol == 17
	if err != nil || req.SID != v.sid || req.AppID != "l3" || req.ConntrackHash == 0 || f.Atype != 2048 || f.SrcAddr != "198.51.100.2" || f.SrcPort == 0 || !dns {
		return f, "", nil, errors.New("unknown L3 flow")
	}
	token := fmt.Sprintf("flow-%d", req.ConntrackHash)
	reply := fmt.Sprintf(`{"code":0,"data":{"conntrackHash":%d,"connectToken":%q}}`, req.ConntrackHash, token)
	return f, token, []byte(reply), nil
}

func (f l3Flow) matches(ip header.IPv4) bool {
	return ip.IsValid(len(ip)) && ip.TotalLength() == uint16(len(ip)) && ip.FragmentOffset() == 0 && !ip.More() &&
		int(ip.Protocol()) == f.Protocol && ip.SourceAddress().String() == f.SrcAddr && ip.DestinationAddress().String() == f.DestAddr &&
		len(ip.Payload()) >= 4 && binary.BigEndian.Uint16(ip.Payload()) == f.SrcPort && binary.BigEndian.Uint16(ip.Payload()[2:]) == f.DestPort
}

func (v *virtualCampus) ServeL3(c net.Conn) error {
	r := bufio.NewReader(c)
	if _, err := r.Peek(1); err != nil {
		if err == io.EOF {
			return nil
		}
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol}})
	link := channel.New(128, 1400, "")
	var workers sync.WaitGroup
	defer func() { cancel(); s.Destroy(); link.Close(); workers.Wait() }()
	if err := s.CreateNIC(1, link); err != nil {
		return errors.New(err.String())
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	for _, host := range []string{primaryDNS, secondaryDNS, gatewayDNS} {
		addr := tcpip.AddrFrom4(netip.MustParseAddr(host).As4())
		proto := tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: tcpip.FullPrefix(addr)}
		if err := s.AddProtocolAddress(1, proto, stack.AddressProperties{}); err != nil {
			return errors.New(err.String())
		}
		dst := tcpip.FullAddress{Addr: addr, Port: 53}
		u, err := gonet.DialUDP(s, &dst, nil, header.IPv4ProtocolNumber)
		if err != nil {
			return err
		}
		defer u.Close()
		workers.Go(func() { v.serveUDP(u, host) })
	}
	return v.forward(ctx, c, r, link, &workers)
}

func (v *virtualCampus) echo(c net.Conn) {
	// Read one byte beyond the expected payload so a full echo alone
	// cannot satisfy the assertion. Only EOF unlocks the trailer.
	n, err := io.Copy(c, io.LimitReader(c, (256<<10)+1))
	if err != nil || n != 256<<10 {
		v.record("echo_interrupted")
		return
	}
	v.record("echo_eof")
	io.WriteString(c, "done")
}

func (v *virtualCampus) serveUDP(conn net.PacketConn, host string) {
	var q [4096]byte
	for {
		n, peer, err := conn.ReadFrom(q[:])
		if err != nil {
			return
		}
		reply, err := v.answerDNS(host, "udp", q[:n])
		if err != nil {
			v.record("dns_error")
			continue
		}
		if reply != nil {
			if _, err = conn.WriteTo(reply, peer); err != nil {
				v.record("dns_error")
			}
		}
	}
}

func (v *virtualCampus) forward(ctx context.Context, c net.Conn, r *bufio.Reader, link *channel.Endpoint, workers *sync.WaitGroup) error {
	// Each DNS session starts its own token sequence.
	flows := make(map[string]l3Flow)
	send := func(prefix, body []byte) error {
		msg := binary.BigEndian.AppendUint16(prefix, uint16(len(body)))
		_, err := c.Write(append(msg, body...))
		return err
	}
	workers.Go(func() {
		for pkt := link.ReadContext(ctx); pkt != nil; pkt = link.ReadContext(ctx) {
			view := pkt.ToView()
			pkt.DecRef()
			err := send([]byte{5, 0x94}, view.AsSlice())
			view.Release()
			if err != nil {
				return
			}
		}
	})

	for {
		c.SetDeadline(time.Now().Add(15 * time.Second))
		var cmd [2]byte
		if _, err := io.ReadFull(r, cmd[:]); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		switch cmd {
		case [2]byte{5, 0x13}:
			body, err := readPayload(r)
			if err != nil {
				return err
			}
			flow, token, reply, err := v.authorize(body)
			if err != nil {
				v.record("unexpected_flow")
				return err
			}
			if v.mode == "reject" {
				v.record("session_rejected")
				return send([]byte{5, 0x93, 1}, []byte(`{"code":10000004}`))
			}
			flows[token] = flow
			v.record("authorized")
			if err := send([]byte{5, 0x93, 0}, reply); err != nil {
				return err
			}
		case [2]byte{5, 0x14}:
			size, err := r.ReadByte()
			if err != nil {
				return err
			}
			token := make([]byte, int(size)+3)
			if _, err := io.ReadFull(r, token); err != nil {
				return err
			}
			flow, ok := flows[string(token[:size])]
			if !ok || string(token[size:]) != "\x00\x00\x01" {
				return errors.New("unknown L3 token")
			}
			body, err := readPayload(r)
			if err != nil || !flow.matches(header.IPv4(body)) {
				return errors.New("L3 packet outside authorized flow")
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(body)})
			link.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		case [2]byte{5, 0x15}:
			if msg, err := readPayload(r); err != nil || len(msg) != 0 {
				return errors.New("invalid heartbeat")
			}
			if err := send([]byte{5, 0x95}, nil); err != nil {
				return err
			}
		default:
			return errors.New("unknown L3 command")
		}
	}
}

func (v *virtualCampus) answerDNS(host, network string, query []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if msg.Unpack(query) != nil || msg.Response || len(msg.Questions) != 1 || msg.Questions[0].Type != dnsmessage.TypeA || msg.Questions[0].Class != dnsmessage.ClassINET || !strings.EqualFold(msg.Questions[0].Name.String(), v.host+".") {
		return nil, errors.New("unexpected DNS question")
	}
	v.record(host + "/" + network)
	if v.mode == "udp-drop" && network == "udp" || v.mode == "failover" && host == primaryDNS {
		return nil, nil
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: msg.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}, Questions: msg.Questions}
	if v.mode == "nxdomain" {
		reply.RCode = dnsmessage.RCodeNameError
		return reply.Pack()
	}
	ips := [][4]byte{{192, 0, 2, 20}}
	if v.mode == "multi" {
		ips = append([][4]byte{{192, 0, 2, 21}}, ips...)
	}
	for _, ip := range ips {
		reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: ip}})
	}
	return reply.Pack()
}
