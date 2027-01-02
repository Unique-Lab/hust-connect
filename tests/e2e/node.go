// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Only the manual-denial scenario may name its bound loopback trap.
type denyDirectOrigin struct {
	http.Handler
	target netip.AddrPort
}

type sharedIPHandler struct{ http.Handler }

type node struct {
	Addr        string
	Active      atomic.Int32
	sid, appID  string
	deny        bool
	handler     http.Handler
	record      func(string)
	listener    net.Listener
	workers     sync.WaitGroup
	connections sync.Map
}

func startNode(t *testing.T, cert tls.Certificate, sid, appID string, deny bool, handler http.Handler, record func(string)) *node {
	t.Helper()
	return listenNode(t, "127.0.0.1:0", cert, sid, appID, deny, handler, record)
}

func listenNode(t *testing.T, address string, cert tls.Certificate, sid, appID string, deny bool, handler http.Handler, record func(string)) *node {
	ln, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{Addr: ln.Addr().String(), sid: sid, appID: appID, deny: deny, handler: handler, record: record, listener: ln}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	t.Cleanup(n.Close)
	n.workers.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					record("node_error")
				}
				return
			}
			n.Active.Add(1)
			n.connections.Store(c, true)
			n.workers.Go(func() {
				defer n.Active.Add(-1)
				defer n.connections.Delete(c)
				defer c.Close()
				if err := n.serve(tls.Server(c, cfg)); err != nil {
					record("node_error")
				}
			})
		}
	})
	return n
}

func (n *node) Close() {
	n.listener.Close()
	n.connections.Range(func(c, _ any) bool { c.(net.Conn).Close(); return true })
	n.workers.Wait()
}

func (n *node) serve(c *tls.Conn) error {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	n.record("probing")
	if err := c.Handshake(); err != nil {
		return err
	}
	event, err := n.handshake(c, c)
	if err != nil {
		return err
	}
	n.record(event)
	switch event {
	case primaryDNS, secondaryDNS, gatewayDNS:
		q, err := readPayload(c)
		if err != nil {
			return err
		}
		answer, err := n.handler.(*virtualCampus).answerDNS(event, "tcp", q)
		if err != nil || answer == nil {
			return err
		}
		_, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
		return err
	case "tcp":
		if v, ok := n.handler.(*virtualCampus); ok && v.mode == "echo" {
			v.echo(c)
			return nil
		}
		if h, ok := n.handler.(interface{ ServeTunnel(net.Conn) }); ok {
			h.ServeTunnel(c)
			return nil
		}
		return serveOrigin(c, n.handler)
	case "vip":
		// Operational L3 connections use exactly the same first exchange.
		if h, ok := n.handler.(interface{ ServeL3(net.Conn) error }); ok {
			return h.ServeL3(c)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != io.EOF {
			return errors.New("unexpected L3 data")
		}
	}
	return nil
}

func readPayload(r io.Reader) ([]byte, error) {
	var length uint16
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	payload := make([]byte, length)
	_, err := io.ReadFull(r, payload)
	return payload, err
}

func (n *node) handshake(r io.Reader, w io.Writer) (string, error) {
	var hello [5]byte
	if _, err := io.ReadFull(r, hello[:]); err == io.EOF {
		return "probe", nil
	} else if err != nil {
		return "", err
	}
	payload, err := readPayload(r)
	if err != nil {
		return "", err
	}
	var req struct{ SID, AppID, DestAddr, DestIP, URL string }
	if json.Unmarshal(payload, &req) != nil || req.SID == "" || req.SID != n.sid {
		return "", errors.New("invalid session")
	}
	var dst [10]byte
	if _, err := io.ReadFull(r, dst[:]); err != nil {
		return "", err
	}
	var event string
	var reply [10]byte
	switch hello {
	case [5]byte{5, 1, 0xd0, 0x53, 0}:
		if dst != [10]byte{5, 4, 0, 1} {
			return "", errors.New("invalid VIP request")
		}
		event = "vip"
		reply = [10]byte{5, 0, 0, 1, 198, 51, 100, 2}
	case [5]byte{5, 1, 0x81, 0x53, 3}:
		// A single endpoint represents the major group. Its application and
		// SOCKS destination must agree, even when the proxy received an IP.
		domain := req.DestAddr == "portal.campus.test:8080" && req.DestIP == "192.0.2.10"
		ip := req.DestAddr == "192.0.2.10:8080" && req.DestIP == ""
		expected := n.appID
		_, shared := n.handler.(sharedIPHandler)
		if shared && req.DestAddr == "alias.campus.test:8080" && req.DestIP == "192.0.2.10" {
			domain = true
			expected = "alias"
		}
		wire := [10]byte{5, 1, 0, 1, 192, 0, 2, 10, 0x1f, 0x90}
		if v, ok := n.handler.(*virtualCampus); ok && req.AppID == "l3" {
			expected = "l3"
			domain = req.DestAddr == v.host+":8090" && req.DestIP == serviceIP
			ip = req.DestAddr == serviceIP+":8090" && req.DestIP == ""
			wire = [10]byte{5, 1, 0, 1, 192, 0, 2, 20, 0x1f, 0x9a}
			for _, server := range []string{primaryDNS, secondaryDNS, gatewayDNS} {
				if req.DestAddr == server+":53" && req.DestIP == "" {
					ip = true
					wire = [10]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 53}
					copy(wire[4:8], netip.MustParseAddr(server).AsSlice())
					event = server
				}
			}
		}
		if origin, ok := n.handler.(denyDirectOrigin); ok && n.deny {
			port := origin.target.Port()
			expected = "denied"
			ip = false
			domain = req.DestAddr == "denied.test:"+strconv.Itoa(int(port)) && req.DestIP == "127.0.0.1"
			wire = [10]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
		}
		if n.deny && req.DestAddr == "10.90.0.1:8080" && req.DestIP == "" && n.handler == nil {
			expected = "private"
			ip = true
			wire = [10]byte{5, 1, 0, 1, 10, 90, 0, 1, 0x1f, 0x90}
		}
		if req.AppID != expected || (!domain && !ip) || req.URL != "tcp://"+req.DestAddr || dst != wire {
			return "", errors.New("unexpected TCP target")
		}
		if shared {
			n.record("resource_" + expected)
		}
		if event == "" {
			event = "tcp"
		}
		reply = [10]byte{5, 0, 0, 1}
		if n.deny {
			event = "denied"
			reply[1] = 2
		}
	default:
		return "", errors.New("unexpected method")
	}
	msg := append([]byte{5, hello[2], 0x53, 0, 0, 10}, `{"code":0}`...)
	_, err = w.Write(append(msg, reply[:]...))
	return event, err
}

// Pass only the authenticated stream to net/http. No target socket is
// opened, and no client-supplied address is ever dialled.
type streamListener struct {
	net.Conn
	accepted bool
}

func (l *streamListener) Addr() net.Addr { return l.LocalAddr() }

func (l *streamListener) Accept() (net.Conn, error) {
	if l.accepted {
		return nil, io.EOF
	}
	l.accepted = true
	return l.Conn, nil
}

func (l *streamListener) Close() error { return nil }

func serveOrigin(c net.Conn, h http.Handler) error {
	done := make(chan struct{})
	s := http.Server{Handler: h, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 32 << 10,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed || state == http.StateHijacked {
				close(done)
			}
		},
	}
	if err := s.Serve(&streamListener{Conn: c}); err != io.EOF {
		return err
	}
	<-done
	return nil
}
