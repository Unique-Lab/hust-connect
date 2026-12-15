// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"github.com/Unique-Lab/hust-connect/internal/relay"

	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
)

// The core resolves SOCKS5 domain names using the gateway's resource policy.
func serveSOCKS(ctx context.Context, listener net.Listener, dial DialContext) error {
	ctx, cancel := context.WithCancel(ctx)
	var active sync.WaitGroup
	defer func() {
		cancel()
		active.Wait()
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		active.Go(func() {
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			serveSOCKSConn(ctx, conn, dial)
		})
	}
}

func serveSOCKSConn(ctx context.Context, client net.Conn, dial DialContext) {
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = client.Write([]byte{5, 0xff})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [4]byte
	if _, err := io.ReadFull(client, request[:]); err != nil || request[0] != 5 {
		return
	}
	if request[1] != 1 {
		socksReply(client, 7) // command not supported
		return
	}
	if request[2] != 0 {
		socksReply(client, 1)
		return
	}
	host, ok := readSOCKSHost(client, request[3])
	if !ok {
		socksReply(client, 8) // address type not supported
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(client, portBytes[:]); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBytes[:]))))
	upstream, err := dial(ctx, "tcp", target)
	if err != nil {
		socksReply(client, 1)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stop()
	defer upstream.Close()
	if err := socksReply(client, 0); err != nil {
		return
	}
	relay.TCP(client, upstream, client)
}

func readSOCKSHost(client net.Conn, atyp byte) (string, bool) {
	switch atyp {
	case 1:
		var address [4]byte
		if _, err := io.ReadFull(client, address[:]); err != nil {
			return "", false
		}
		return net.IP(address[:]).String(), true
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(client, length[:]); err != nil || length[0] == 0 {
			return "", false
		}
		address := make([]byte, length[0])
		if _, err := io.ReadFull(client, address); err != nil {
			return "", false
		}
		return string(address), true
	case 4:
		var address [16]byte
		if _, err := io.ReadFull(client, address[:]); err != nil {
			return "", false
		}
		return net.IP(address[:]).String(), true
	default:
		return "", false
	}
}

func socksReply(client net.Conn, code byte) error {
	_, err := client.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
