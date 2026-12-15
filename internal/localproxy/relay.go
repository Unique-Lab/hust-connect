// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"io"
	"net"
	"sync"
)

// relay copies until both directions finish, propagating half-closes as EOF.
func relay(client, upstream net.Conn, clientReader io.Reader) {
	copyDirection := func(dst net.Conn, src io.Reader) {
		if _, err := io.Copy(dst, src); err == nil && closeWrite(dst) == nil {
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
	return conn.Close()
}
