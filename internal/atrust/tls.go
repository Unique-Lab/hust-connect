// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"
)

// withHandshakeDeadline bounds both directions of the protocol exchange. Wait
// for the cancellation callback before clearing deadlines on a live connection.
func withHandshakeDeadline(ctx context.Context, conn net.Conn, exchange func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, hasDeadline := ctx.Deadline()
	if hasDeadline {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		close(interrupted)
	})
	err := exchange()
	if !stop() {
		<-interrupted
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err == nil && hasDeadline {
		return conn.SetDeadline(time.Time{})
	}
	return err
}

func (c *Control) tunnelTLSConfig() *tls.Config {
	return &tls.Config{
		// HUST tunnel nodes present a self-signed certificate for
		// sdp.ssl.com without IP SANs, so standard TLS verification fails.
		// Match the behavior of the official aTrust Windows client
		// and upstream zju-connect by skipping verification unless
		// a CA file or tunnel server name is explicitly provided.
		InsecureSkipVerify:     c.rootCAs == nil && c.tunnelServerName == "",
		RootCAs:                c.rootCAs,
		ServerName:             c.tunnelServerName,
		SessionTicketsDisabled: true,
	}
}

func dialTLSContext(ctx context.Context, dialer UnderlayDialer, network, address string, config *tls.Config) (*tls.Conn, error) {
	if dialer == nil {
		return nil, errors.New("underlay dialer is required")
	}
	rawConn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	if config.ServerName == "" {
		host, _, splitErr := net.SplitHostPort(address)
		if splitErr == nil {
			config.ServerName = host
		}
	}
	tlsConn := tls.Client(rawConn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, &tlsHandshakeError{err}
	}
	return tlsConn, nil
}

type tlsHandshakeError struct{ error }

func (e *tlsHandshakeError) Unwrap() error { return e.error }
