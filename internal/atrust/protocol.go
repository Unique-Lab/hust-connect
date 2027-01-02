// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
)

type dataFrame struct{ payload []byte }

var framePool = sync.Pool{New: func() any { return new(dataFrame) }}

func getFrame(size int) *dataFrame {
	f := framePool.Get().(*dataFrame)
	if cap(f.payload) < size {
		f.payload = make([]byte, size)
	}
	f.payload = f.payload[:size]
	return f
}

func writeFull(w io.Writer, data []byte) error { return dnsutil.WriteFull(w, data) }

func readSizedPayload(r io.Reader) ([]byte, error) { return dnsutil.ReadTCPFrame(r, nil) }

func appendSizedPayload(prefix, payload []byte) ([]byte, error) {
	if len(payload) > 0xFFFF {
		return nil, fmt.Errorf("tunnel payload too large: %d bytes", len(payload))
	}
	return append(binary.BigEndian.AppendUint16(prefix, uint16(len(payload))), payload...), nil
}

func parseTunnelAuthResponse(transport string, payload []byte) error {
	var response struct {
		Code    int64  `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(payload, &response); err != nil {
		return fmt.Errorf("failed to parse %s tunnel auth response: %w", strings.ToLower(transport), err)
	}
	if auth.IsSessionInvalidCode(response.Code) {
		return fmt.Errorf("%s tunnel authentication (code %d): %w", transport, response.Code, auth.ErrSessionInvalid)
	}
	if response.Code != 0 {
		return fmt.Errorf("%s tunnel authentication failed (code %d): %s", strings.ToLower(transport), response.Code, response.Message)
	}
	return nil
}

// exchange sends header + uint16(len(body)) + body + tail, checks expect,
// reads a length-prefixed JSON reply and verifies its status code.
func exchange(w io.Writer, r io.Reader, transport string, header, body, tail, expect []byte) ([]byte, error) {
	msg, err := appendSizedPayload(header, body)
	if err != nil {
		return nil, err
	}
	if err := writeFull(w, append(msg, tail...)); err != nil {
		return nil, err
	}
	head := make([]byte, len(expect))
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, fmt.Errorf("failed to read %s tunnel response: %w", strings.ToLower(transport), err)
	}
	for i := range expect {
		if head[i] != expect[i] {
			return nil, fmt.Errorf("unexpected %s tunnel response header: %x", strings.ToLower(transport), head)
		}
	}
	payload, err := readSizedPayload(r)
	if err != nil {
		return nil, err
	}
	if err := parseTunnelAuthResponse(transport, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// readBound reads a SOCKS5-style bound address reply for TCP connect or L3 VIP.
func readBound(r io.Reader, vip bool) (ip net.IP, reuse bool, err error) {
	var h [4]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return nil, false, err
	}
	if h[0] != l3Version {
		return nil, false, fmt.Errorf("unexpected tunnel reply version: 0x%02X", h[0])
	}
	if h[1] != 0 {
		if !vip && int(h[1]) < len(tcpTunnelConnectErrors) {
			return nil, false, tcpTunnelConnectErrors[h[1]]
		}
		return nil, false, fmt.Errorf("tcp tunnel connect failed with status 0x%02X", h[1])
	}
	n := 6
	switch {
	case h[3] == 1:
	case h[3] == 5 && vip:
		n = 22
	case h[3] == 4 && !vip:
		n = 18
	default:
		return nil, false, errors.New("unexpected tunnel bind address type")
	}
	data := make([]byte, n)
	if _, err = io.ReadFull(r, data); err != nil {
		return nil, false, err
	}
	return net.IPv4(data[0], data[1], data[2], data[3]), h[2] == 0x01, nil
}
