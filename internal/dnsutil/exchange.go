// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package dnsutil

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"
)

// Reuse full-size upstream read buffers. Copy only the received bytes.
var dnsBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

// ExchangeTCP returns a DNS message without the TCP length prefix.
func ExchangeTCP(ctx context.Context, dial func(context.Context) (net.Conn, error), packet []byte) ([]byte, error) {
	frame, err := Forward(ctx, dial, packet, false)
	if err != nil {
		return nil, err
	}
	return frame[2:], nil
}

// Forward sends an unframed query and returns a reply ready for the client,
// including the length prefix for TCP.
func Forward(ctx context.Context, dial func(context.Context) (net.Conn, error), packet []byte, udp bool) ([]byte, error) {
	if len(packet) < 12 {
		return nil, io.ErrUnexpectedEOF
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if err := WriteMessage(conn, packet, udp); err != nil {
		return nil, err
	}
	buf := dnsBuffers.Get().(*[65535]byte)
	defer dnsBuffers.Put(buf)
	data, err := ReadMessage(conn, buf[:], udp)
	if err != nil {
		return nil, err
	}
	if len(data) < 12 || !bytes.Equal(data[:2], packet[:2]) || data[2]&0x80 == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	if !udp {
		out := make([]byte, 2+len(data))
		binary.BigEndian.PutUint16(out, uint16(len(data)))
		copy(out[2:], data)
		return out, nil
	}
	return bytes.Clone(data), nil
}

func ReadMessage(conn net.Conn, buf []byte, udp bool) ([]byte, error) {
	if udp {
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	return ReadTCPFrame(conn, buf)
}

func WriteMessage(conn net.Conn, packet []byte, udp bool) error {
	if !udp {
		if len(packet) > 65535 {
			return io.ErrShortBuffer
		}
		packet = append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	}
	return WriteFull(conn, packet)
}
