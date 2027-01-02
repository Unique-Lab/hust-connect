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
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"golang.org/x/net/dns/dnsmessage"
)

type forwardDNS func(context.Context) (net.Conn, error)

// Reuse full-size upstream read buffers. Copy only the received bytes.
var dnsBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

// ExchangeDNS exchanges one DNS message over a dedicated connection.
func ExchangeDNS(ctx context.Context, dial func(context.Context) (net.Conn, error), packet []byte, udp bool) ([]byte, error) {
	return exchangeDNS(ctx, dial, packet, udp, false)
}

func exchangeDNS(ctx context.Context, dial func(context.Context) (net.Conn, error), packet []byte, udp, keepFrame bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer closeOnCancel(ctx, conn)()
	if err := writeDNS(conn, packet, udp); err != nil {
		return nil, err
	}
	buf := dnsBuffers.Get().(*[65535]byte)
	defer dnsBuffers.Put(buf)
	data, err := readDNS(conn, buf[:], udp)
	if err != nil {
		return nil, err
	}
	if len(data) < 12 || !bytes.Equal(data[:2], packet[:2]) || data[2]&0x80 == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	if !udp && keepFrame {
		out := make([]byte, 2+len(data))
		binary.BigEndian.PutUint16(out, uint16(len(data)))
		copy(out[2:], data)
		return out, nil
	}
	return bytes.Clone(data), nil
}

func readDNS(conn net.Conn, buf []byte, udp bool) ([]byte, error) {
	if udp {
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	return dnsutil.ReadTCPFrame(conn, buf)
}

func writeDNS(conn net.Conn, packet []byte, udp bool) error {
	if !udp {
		if len(packet) > 65535 {
			return io.ErrShortBuffer
		}
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	return dnsutil.WriteFull(conn, packet)
}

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
	if !udp {
		if !campus && len(dns.tcpSlots) >= dnsTCPBudget-16 {
			return false
		}
		select {
		case dns.tcpSlots <- struct{}{}:
		default:
			return false
		}
	}
	select {
	case dns.slots <- struct{}{}:
		(*active)++
	default:
		if !udp {
			<-dns.tcpSlots
		}
		return false
	}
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
		packet, err := readDNS(conn, buf, udp)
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
		reply, host := dnsReply(packet)
		if reply == nil {
			if !udp {
				return
			}
			continue
		}
		if len(reply.Questions) == 0 {
			send(packDNS(reply, udp))
			continue
		}
		campus := dns.isCampusHost(host)
		if !dns.admit(&active, campus, udp) {
			reply.RCode = dnsmessage.RCodeServerFailure
			send(packDNS(reply, udp))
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
				<-dns.slots
				if !udp {
					<-dns.tcpSlots
				}
				dns.mu.Unlock()
			}()
			if campus {
				send(dns.answer(ctx, reply, host, udp))
				return
			}
			data, err := exchangeDNS(ctx, forward, wire, udp, true)
			if err != nil {
				reply.RCode = dnsmessage.RCodeServerFailure
				send(packDNS(reply, udp))
				return
			}
			send(data)
		})
	}
}
