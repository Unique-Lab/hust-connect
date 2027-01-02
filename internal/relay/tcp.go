// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"io"
	"net"
	"sync"
)

// copyBufSize matches the 16 KiB TLS record plaintext limit so non-splice
// streams (TLS, buffered proxy readers) halve per-connection buffer memory
// compared to io.Copy's 32 KiB default without losing throughput.
const copyBufSize = 16 << 10

// TCP copies until both directions finish, propagating half-closes as EOF.
// clientReader may include bytes buffered during a proxy handshake.
func TCP(client, upstream net.Conn, clientReader io.Reader) {
	copyDirection := func(dst net.Conn, src io.Reader) {
		var err error
		_, dstTCP := dst.(*net.TCPConn)
		_, srcTCP := src.(*net.TCPConn)
		if dstTCP && srcTCP {
			_, err = io.Copy(dst, src)
		} else {
			buf := make([]byte, copyBufSize)
			_, err = io.CopyBuffer(dst, src, buf)
		}
		if err == nil && closeWrite(dst) == nil {
			return
		}
		_ = client.Close()
		_ = upstream.Close()
	}
	var done sync.WaitGroup
	done.Go(func() { copyDirection(upstream, clientReader) })
	copyDirection(client, upstream)
	done.Wait()
}

func closeWrite(conn net.Conn) error {
	if conn, ok := conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return io.ErrClosedPipe
}
