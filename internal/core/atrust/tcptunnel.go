// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type tcpTunnelConn struct {
	net.Conn
	reader    *bufio.Reader
	readMu    sync.Mutex
	writeMu   sync.Mutex
	remaining int // unread bytes in the current data frame
	reuse     bool
	raw       bool

	closeWriteOnce sync.Once
	closeWriteErr  error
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

type tcpTunnelAuthRequest struct {
	SID           string   `json:"sid"`
	AppID         string   `json:"appId"`
	URL           string   `json:"url"`
	DeviceID      string   `json:"deviceId"`
	ConnectionID  string   `json:"connectionId"`
	ProcHash      string   `json:"procHash"`
	UserName      string   `json:"userName"`
	RCAppliedInfo int      `json:"rcAppliedInfo"`
	Lang          string   `json:"lang"`
	DestAddr      string   `json:"destAddr"`
	DestIP        string   `json:"destIP,omitempty"`
	Env           trustEnv `json:"env"`
	XRequestSig   string   `json:"xRequestSig"`
}

func marshalTCPTunnelAuthRequest(request tcpTunnelAuthRequest, signKey []byte) ([]byte, error) {
	unsigned, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal tcp tunnel auth request: %w", err)
	}
	request.XRequestSig = auth.Signature(signKey, unsigned)
	if signed, ok := appendRequestSignature(unsigned, request.XRequestSig); ok {
		return signed, nil
	}
	signed, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal signed tcp tunnel auth request: %w", err)
	}
	return signed, nil
}

func writeTCPTunnelInitialMessages(writer io.Writer, initMsg, destMsg []byte) error {
	message := append(initMsg, destMsg...)
	if err := writeFull(writer, message); err != nil {
		return fmt.Errorf("failed to send tcp tunnel handshake: %w", err)
	}
	return nil
}

func encodeTCPTunnelDestination(host string, port int, zeroRTT bool) ([]byte, error) {
	rsv := byte(0)
	if zeroRTT {
		rsv = 1
	}
	msg := []byte{0x05, 0x01, rsv}
	if ip := net.ParseIP(host); ip != nil {
		if ipv4 := ip.To4(); ipv4 != nil {
			msg = append(msg, 0x01)
			msg = append(msg, ipv4...)
		} else {
			msg = append(msg, 0x04)
			msg = append(msg, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid TCP tunnel destination hostname length: %d", len(host))
		}
		msg = append(msg, 0x03, byte(len(host)))
		msg = append(msg, host...)
	}
	return binary.BigEndian.AppendUint16(msg, uint16(port)), nil
}

func readSOCKS5ConnectReply(reader *bufio.Reader) (status byte, reuse bool, err error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(reader, header); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel connect reply: %w", err)
	}
	if header[0] != 0x05 {
		return 0, false, fmt.Errorf("unexpected tcp tunnel connect version: 0x%02X", header[0])
	}
	if header[1] != 0x00 {
		return header[1], false, nil
	}
	var addressLength int
	switch header[3] {
	case 0x01:
		addressLength = net.IPv4len
	case 0x04:
		addressLength = net.IPv6len
	default:
		return 0, false, fmt.Errorf("unexpected tcp tunnel bind address type: 0x%02X", header[3])
	}
	if _, err := reader.Discard(addressLength + 2); err != nil {
		return 0, false, fmt.Errorf("failed to read tcp tunnel bind address: %w", err)
	}
	return 0, header[2] == 0x01, nil
}

func readTCPConnectReply(ctx context.Context, reader *bufio.Reader) (bool, error) {
	serverHello := make([]byte, 2)
	if _, err := io.ReadFull(reader, serverHello); err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel server hello: %w", err)
	}
	if serverHello[0] != 0x05 || serverHello[1] != 0x81 {
		return false, fmt.Errorf("unexpected tcp tunnel server hello: %02X %02X", serverHello[0], serverHello[1])
	}

	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(reader, authHeader); err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel auth response: %w", err)
	}
	if authHeader[0] != 0x53 || authHeader[1] != 0x00 {
		return false, fmt.Errorf("unexpected tcp tunnel auth response: %02X %02X", authHeader[0], authHeader[1])
	}
	response, err := readSizedPayload(reader)
	if err != nil {
		return false, fmt.Errorf("failed to read tcp tunnel protocol response: %w", err)
	}
	if err := parseTunnelAuthResponse("TCP", response); err != nil {
		return false, err
	}

	status, reuse, err := readSOCKS5ConnectReply(reader)
	if err != nil {
		return false, err
	}
	log.RouteTracef(ctx, "stage=gateway-reply transport=tcp-tunnel status=0x%02x", status)

	if int(status) < len(tcpTunnelConnectErrors) {
		return reuse, tcpTunnelConnectErrors[status]
	}
	return false, fmt.Errorf("tcp tunnel connect failed with status 0x%02X", status)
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
	for c.remaining == 0 {
		header, err := c.reader.Peek(4)
		if err != nil {
			if err == io.EOF && len(header) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		kind := binary.BigEndian.Uint16(header)
		length := binary.BigEndian.Uint16(header[2:])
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
	n, err := c.reader.Read(b[:min(len(b), c.remaining)])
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
		chunk := b[written : written+chunkSize]
		frame := buf.payload[:4+chunkSize]
		frame[0], frame[1] = 1, 0
		binary.BigEndian.PutUint16(frame[2:4], uint16(chunkSize))
		copy(frame[4:], chunk)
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
	buf := getFrame(32 << 10)
	defer framePool.Put(buf)
	var total int64
	for {
		for c.remaining == 0 {
			header, err := c.reader.Peek(4)
			if err != nil {
				if err == io.EOF {
					if len(header) == 0 {
						return total, nil
					}
					err = io.ErrUnexpectedEOF
				}
				return total, err
			}
			kind := binary.BigEndian.Uint16(header)
			length := binary.BigEndian.Uint16(header[2:])
			_, _ = c.reader.Discard(4)
			switch kind {
			case 0x0100:
				c.remaining = int(length)
			case 0x0101:
				return total, nil
			default:
				return total, fmt.Errorf("unexpected TCP tunnel data frame header: %04x %04x", kind, length)
			}
		}
		n, readErr := c.reader.Read(buf.payload[:min(c.remaining, len(buf.payload))])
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
			if c.remaining > 0 {
				if readErr == io.EOF {
					return total, io.ErrUnexpectedEOF
				}
				return total, readErr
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
	snapshot := c.snapshot()
	sid, err := snapshot.sessionSID()
	if err != nil {
		return nil, err
	}
	if route.AppID == "" {
		return nil, fmt.Errorf("host:%s port:%d is not resource: %w", addr.Addr(), addr.Port(), ErrResourceNotFound)
	}

	nodeAddr := snapshot.nodes.nodeForGroup(route.NodeGroupID)
	if nodeAddr == "" {
		return nil, fmt.Errorf("no available aTrust node for group %q", route.NodeGroupID)
	}
	env := chromeTunnelEnv
	if addr.Port() == 22 {
		env = sshTunnelEnv
	}
	realDstHost, destAddr, destIP := tcpTunnelDestinations(addr, route)
	authRequest := tcpTunnelAuthRequest{
		SID:          sid.sid,
		AppID:        route.AppID,
		URL:          "tcp://" + destAddr,
		DeviceID:     c.setup.identity.deviceID,
		ConnectionID: c.setup.identity.connectionID,
		ProcHash:     env.Application.Runtime.Process.Fingerprint,
		Env:          env,
		UserName:     c.setup.identity.username,
		Lang:         "en-US",
		DestAddr:     destAddr,
		DestIP:       destIP,
	}
	msgBytes, err := marshalTCPTunnelAuthRequest(authRequest, c.setup.identity.signKey[:])
	if err != nil {
		return nil, err
	}
	initMsg, err := appendSizedPayload([]byte{0x05, 0x01, 0x81, 0x53, 0x03}, msgBytes)
	if err != nil {
		return nil, err
	}
	destMsg, err := encodeTCPTunnelDestination(realDstHost, int(addr.Port()), c.setup.zeroRTT)
	if err != nil {
		return nil, err
	}

	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, tcpTunnelHandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	conn, err := dialTLSContext(ctx, c.setup.dialer, "tcp", nodeAddr, c.setup.tunnelTLS)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to aTrust server: %w", err)
	}
	tunnelConn := &tcpTunnelConn{
		Conn:   conn,
		reader: bufio.NewReader(conn),
		raw:    !c.setup.zeroRTT,
	}
	var reuse bool
	err = withHandshakeDeadline(ctx, conn, func() error {
		if err := writeTCPTunnelInitialMessages(conn, initMsg, destMsg); err != nil {
			return err
		}
		var err error
		reuse, err = readTCPConnectReply(ctx, tunnelConn.reader)
		return err
	})
	if err != nil {
		// A failed handshake has no data stream to close gracefully.
		_ = conn.NetConn().Close()
		if errors.Is(err, auth.ErrSessionInvalid) {
			c.rejectHandshake(sid.generation, route.NodeGroupID, nodeAddr, err)
		}
		return nil, err
	}
	tunnelConn.reuse = c.setup.zeroRTT && reuse
	return tunnelConn, nil
}
