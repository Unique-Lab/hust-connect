// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type tcpTunnelConn struct {
	net.Conn
	reader    *bufio.Reader
	readMu    sync.Mutex
	writeMu   sync.Mutex
	remaining int // unread bytes in the current data frame
	reuse     bool
	raw       bool

	release        func()
	closeWriteOnce sync.Once
	closeWriteErr  error
}

func (c *tcpTunnelConn) Close() error {
	if c.release != nil {
		c.release()
	}
	return c.Conn.Close()
}

const tcpTunnelHandshakeTimeout = 18 * time.Second

// ErrTCPTunnelConnectionNotAllowed means the gateway rejected the TCP connect request before data transfer.
var ErrTCPTunnelConnectionNotAllowed = errors.New("tcp tunnel connection not allowed")

var tcpTunnelConnectErrors = [...]error{
	0x01: errors.New("tcp tunnel server failure"),
	0x02: ErrTCPTunnelConnectionNotAllowed,
	0x03: errors.New("network is unreachable"),
	0x04: errors.New("host is unreachable"),
	0x05: errors.New("connection refused"),
	0x06: errors.New("tcp tunnel TTL expired"),
	0x07: errors.New("tcp tunnel command not supported"),
	0x08: errors.New("tcp tunnel address type not supported"),
}

func encodeTCPTunnelDestination(host string, port int, zeroRTT bool) ([]byte, error) {
	rsv := byte(0)
	if zeroRTT {
		rsv = 1
	}
	msg := []byte{0x05, 0x01, rsv}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			msg = append(append(msg, 0x01), ipv4...)
		} else {
			msg = append(append(msg, 0x04), ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid TCP tunnel destination hostname length: %d", len(host))
		}
		msg = append(append(msg, 0x03, byte(len(host))), host...)
	}
	return binary.BigEndian.AppendUint16(msg, uint16(port)), nil
}

func (c *tcpTunnelConn) nextFrame() (int, error) {
	for c.remaining == 0 {
		header, err := c.reader.Peek(4)
		if err != nil {
			if err == io.EOF && len(header) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		kind, length := binary.BigEndian.Uint16(header), binary.BigEndian.Uint16(header[2:])
		_, _ = c.reader.Discard(4)
		switch kind {
		case 0x0100:
			c.remaining = int(length)
		case 0x0101:
			return 0, io.EOF
		default:
			return 0, fmt.Errorf("unexpected TCP tunnel data frame header: %04x %04x", kind, length)
		}
	}
	return c.remaining, nil
}

func (c *tcpTunnelConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		return c.reader.Read(b)
	}
	rem, err := c.nextFrame()
	if err != nil {
		return 0, err
	}
	n, err := c.reader.Read(b[:min(len(b), rem)])
	c.remaining -= n
	if err == io.EOF && c.remaining != 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (c *tcpTunnelConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	if c.raw {
		return c.Conn.Write(b)
	}
	buf := getFrame(4 + min(len(b), 0xffff))
	defer framePool.Put(buf)
	written := 0
	for written < len(b) {
		chunkSize := min(len(b)-written, 0xFFFF)
		frame := buf.payload[:4+chunkSize]
		frame[0], frame[1] = 1, 0
		binary.BigEndian.PutUint16(frame[2:4], uint16(chunkSize))
		copy(frame[4:], b[written:written+chunkSize])
		if err := writeFull(c.Conn, frame); err != nil {
			return written, err
		}
		written += chunkSize
	}
	return written, nil
}

func (c *tcpTunnelConn) WriteTo(w io.Writer) (int64, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.raw {
		return io.Copy(w, c.reader)
	}
	buf := getFrame(0xffff)
	defer framePool.Put(buf)
	var total int64
	for {
		rem, err := c.nextFrame()
		if err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
		n, readErr := c.reader.Read(buf.payload[:min(rem, len(buf.payload))])
		c.remaining -= n
		for written := 0; written < n; {
			m, err := w.Write(buf.payload[written:n])
			if m > 0 {
				written += m
				total += int64(m)
			}
			if err != nil {
				return total, err
			}
			if m == 0 {
				return total, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if c.remaining > 0 && readErr == io.EOF {
				return total, io.ErrUnexpectedEOF
			}
			if readErr == io.EOF {
				return total, nil
			}
			return total, readErr
		}
	}
}

func (c *tcpTunnelConn) ReadFrom(r io.Reader) (int64, error) {
	if c.raw {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		return io.Copy(c.Conn, r)
	}
	buf := getFrame(4 + 0xffff)
	defer framePool.Put(buf)
	var total int64
	for {
		n, readErr := r.Read(buf.payload[4:])
		if n > 0 {
			frame := buf.payload[:4+n]
			frame[0], frame[1] = 1, 0
			binary.BigEndian.PutUint16(frame[2:4], uint16(n))
			c.writeMu.Lock()
			err := writeFull(c.Conn, frame)
			c.writeMu.Unlock()
			if err != nil {
				return total, err
			}
			total += int64(n)
		}
		if readErr != nil {
			if readErr == io.EOF {
				return total, nil
			}
			return total, readErr
		}
	}
}

func (c *tcpTunnelConn) CloseWrite() error {
	c.closeWriteOnce.Do(func() {
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if c.reuse {
			c.closeWriteErr = writeFull(c.Conn, []byte{0x01, 0x01, 0x00, 0x00})
			return
		}
		if conn, ok := c.Conn.(interface{ CloseWrite() error }); ok {
			c.closeWriteErr = conn.CloseWrite()
		}
	})
	return c.closeWriteErr
}

func tcpTunnelDestinations(addr netip.AddrPort, route TCPRoute) (host, destAddr, destIP string) {
	host = addr.Addr().String()
	if route.Host == "" {
		return host, addr.String(), ""
	}
	destAddr = net.JoinHostPort(route.Host, strconv.Itoa(int(addr.Port())))
	if route.AddrPretend {
		return route.Host, destAddr, ""
	}
	return host, destAddr, host
}

func (c *DataPlane) DialTCP(ctx context.Context, addr netip.AddrPort, route TCPRoute) (net.Conn, error) {
	if route.AppID == "" {
		return nil, fmt.Errorf("host:%s port:%d is not resource: %w", addr.Addr(), addr.Port(), ErrResourceNotFound)
	}
	env, procHash := chromeTunnelEnv, chromeProcHash
	if addr.Port() == 22 {
		env, procHash = sshTunnelEnv, sshProcHash
	}
	realDstHost, destAddr, destIP := tcpTunnelDestinations(addr, route)
	destMsg, err := encodeTCPTunnelDestination(realDstHost, int(addr.Port()), c.setup.zeroRTT)
	if err != nil {
		return nil, err
	}
	var tunnelConn *tcpTunnelConn
	_, err = c.dialNode(ctx, route.NodeGroupID, tcpTunnelHandshakeTimeout, func(sid sessionTicket, conn *tls.Conn) error {
		req := authRequest{
			SID: sid.sid, AppID: route.AppID, URL: "tcp://" + destAddr,
			DeviceID: c.setup.identity.deviceID, ConnectionID: c.setup.identity.connectionID,
			ProcHash: procHash, Env: env, UserName: c.setup.identity.username,
			Lang: "en-US", DestAddr: destAddr, DestIP: destIP,
		}
		msgBytes, err := marshalSignedAuth(req, c.setup.identity.signKey[:])
		if err != nil {
			return err
		}
		reader := bufio.NewReader(conn)
		if _, err := exchange(conn, reader, "TCP", []byte{0x05, 0x01, 0x81, 0x53, 0x03}, msgBytes, destMsg, []byte{0x05, 0x81, 0x53, 0x00}); err != nil {
			return err
		}
		_, reuse, err := readBound(reader, false)
		if err != nil {
			return err
		}
		tunnelConn = &tcpTunnelConn{Conn: conn, reader: reader, raw: !c.setup.zeroRTT, reuse: c.setup.zeroRTT && reuse}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.active.Add(1)
	tunnelConn.release = sync.OnceFunc(func() { c.active.Add(-1) })
	return tunnelConn, nil
}
