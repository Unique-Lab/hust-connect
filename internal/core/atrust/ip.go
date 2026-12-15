// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

func readL3SessionReply(reader io.Reader, ipv4Only bool) (net.IP, error) {
	var method [2]byte
	if _, err := io.ReadFull(reader, method[:]); err != nil {
		return nil, err
	}
	if method[0] != 0x05 || method[1] != 0xD0 {
		return nil, fmt.Errorf("unexpected L3 tunnel auth method response: %x", method)
	}

	var authHeader [2]byte
	if _, err := io.ReadFull(reader, authHeader[:]); err != nil {
		return nil, err
	}
	if authHeader[0] != 0x53 {
		return nil, fmt.Errorf("unexpected L3 tunnel auth response version: 0x%02x", authHeader[0])
	}
	authPayload, err := readSizedPayload(reader)
	if err != nil {
		return nil, err
	}
	var authErr error
	if ipv4Only || len(authPayload) != 0 {
		authErr = parseTunnelAuthResponse("IP", authPayload)
	}
	if authHeader[1] != 0 {
		if authErr != nil {
			return nil, fmt.Errorf("IP tunnel authentication status %d: %w", authHeader[1], authErr)
		}
		return nil, fmt.Errorf("IP tunnel authentication status %d", authHeader[1])
	}
	if authErr != nil {
		return nil, authErr
	}

	vipHeader := make([]byte, 4)
	if _, err := io.ReadFull(reader, vipHeader); err != nil {
		return nil, err
	}
	vipLength, err := parseInitialVIPHeader(vipHeader)
	if err != nil {
		return nil, err
	}
	// The data plane only has an IPv4 stack. A dual-stack operational reply
	// includes the required IPv4 address; an IPv6-only reply is never ready.
	if vipLength == 18 || (ipv4Only && vipLength != 6) {
		return nil, fmt.Errorf("unexpected non-IPv4 VIP response")
	}
	vipData := make([]byte, vipLength)
	if _, err := io.ReadFull(reader, vipData); err != nil {
		return nil, err
	}
	return net.IPv4(vipData[0], vipData[1], vipData[2], vipData[3]), nil
}

func initialVIP(parent context.Context, dialer UnderlayDialer, config *tls.Config, nodes nodeSnapshot, sid string) (net.IP, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	// Only use the probe winners from this session. Prefer the major
	// group, then try distinct endpoints in stable group order.
	seen := make(map[string]bool)
	var lastErr error
	for _, group := range append([]string{nodes.major}, slices.Sorted(maps.Keys(nodes.addresses))...) {
		addr := nodes.addresses[group]
		if addr == "" || seen[addr] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		seen[addr] = true
		vip, err := requestVIP(ctx, dialer, config, addr, sid)
		if err == nil || errors.Is(err, auth.ErrSessionInvalid) {
			return vip, err
		}
		lastErr = err
	}
	if lastErr == nil {
		return nil, fmt.Errorf("no reachable node for ip request")
	}
	return nil, fmt.Errorf("VIP request failed on %d nodes: %w", len(seen), lastErr)
}

func requestVIP(ctx context.Context, dialer UnderlayDialer, config *tls.Config, addr, sid string) (net.IP, error) {
	conn, err := dialTLSContext(ctx, dialer, "tcp", addr, config)
	if err != nil {
		return nil, err
	}
	// TLS Close sets its own write deadline for close_notify. Bound that
	// final write by the shared VIP budget even when the peer stops reading.
	defer func() {
		stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
		_ = conn.Close()
		stop()
	}()

	var vip net.IP
	err = withHandshakeDeadline(ctx, conn, func() error {
		var err error
		vip, err = exchangeL3Session(conn, conn, sid, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	log.Infof("tunnel", "Received IP: %s", vip)
	return vip, nil
}

func exchangeL3Session(writer io.Writer, reader io.Reader, sid string, ipv4Only bool) (net.IP, error) {
	if err := writeL3SessionRequest(writer, sid); err != nil {
		return nil, err
	}
	return readL3SessionReply(reader, ipv4Only)
}

func writeL3SessionRequest(w io.Writer, sid string) error {
	payload, err := json.Marshal(authRequestSID{Sid: sid})
	if err != nil {
		return err
	}
	message, err := appendSizedPayload([]byte{l3Version, 0x01, 0xD0, 0x53, 0x00}, payload)
	if err != nil {
		return err
	}
	return writeFull(w, append(message, 0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
}
