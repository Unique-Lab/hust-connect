// Copyright (c) 2017 Cloverstd
// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: MIT

package ping

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/log"
)

type Target struct {
	Host     string
	Port     int
	Count    int
	Interval time.Duration
	Timeout  time.Duration
}

type Result struct {
	Counter        int
	SuccessCounter int
	TotalDuration  time.Duration
	LastError      error
}

// Probe runs the TCP and TLS checks until all attempts finish or ctx is canceled.
func Probe(ctx context.Context, target Target, dial func(context.Context, string, string) (net.Conn, error), config *tls.Config) Result {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	address := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	if config.ServerName == "" {
		config.ServerName = target.Host
	}

	var result Result
	ticker := time.NewTicker(target.Interval)
	defer ticker.Stop()
	for result.Counter < target.Count {
		if result.Counter > 0 {
			select {
			case <-ctx.Done():
				return result
			case <-ticker.C:
			}
		}
		if ctx.Err() != nil {
			break
		}
		duration, remoteAddr, err := probeOnce(ctx, address, target.Timeout, dial, config)
		if ctx.Err() != nil {
			break
		}
		result.Counter++
		if err != nil {
			result.LastError = err
			log.DebugPrintf("Ping tcp://%s - failed: %s\n", address, err)
			continue
		}
		log.DebugPrintf("Ping tcp://%s(%s) - Connected - time=%s\n", address, remoteAddr, duration)
		result.SuccessCounter++
		result.TotalDuration += duration
	}
	return result
}

func probeOnce(parent context.Context, address string, timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error), config *tls.Config) (time.Duration, net.Addr, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	startedAt := time.Now()
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return 0, nil, contextError(ctx, err)
	}
	defer conn.Close()
	remoteAddr := conn.RemoteAddr()
	tlsConn := tls.Client(conn, config)
	stopClose := context.AfterFunc(ctx, func() {
		_ = tlsConn.Close()
	})
	defer stopClose()
	defer tlsConn.Close()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return 0, remoteAddr, &TLSError{Err: contextError(ctx, err)}
	}
	return time.Since(startedAt), remoteAddr, nil
}

type TLSError struct{ Err error }

func (e *TLSError) Error() string { return e.Err.Error() }
func (e *TLSError) Unwrap() error { return e.Err }

func contextError(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return err
}
