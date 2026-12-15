// Copyright (c) 2017 Cloverstd
// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: MIT

package atrust

import (
	"context"
	"crypto/tls"
	"time"
)

type nodeProbeResult struct {
	Counter, SuccessCounter int
	TotalDuration           time.Duration
	LastError               error
}

func probeNode(ctx context.Context, address string, dial UnderlayDialer, config *tls.Config, firstSuccess bool) (result nodeProbeResult) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for range nodeProbeAttempts {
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
		attempt, cancel := context.WithTimeout(ctx, nodeProbeTimeout)
		start := time.Now()
		conn, err := dialTLSContext(attempt, dial, "tcp", address, config)
		elapsed := time.Since(start)
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		if ctx.Err() != nil {
			break
		}
		result.Counter++
		if err != nil {
			result.LastError = err
			continue
		}
		result.SuccessCounter++
		result.TotalDuration += elapsed
		if firstSuccess {
			break
		}
	}
	return result
}
