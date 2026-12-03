// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: MIT

package atrust

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestProbeCancellationInterruptsDial(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	done := make(chan nodeProbeResult, 1)
	go func() { done <- probeNode(ctx, "node.example.test:443", probeDialFunc(dial), nil) }()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe never started its dial")
	}
	cancel()
	select {
	case result := <-done:
		if result != (nodeProbeResult{}) {
			t.Fatalf("cancelled probe result = %+v, want no completed attempt", result)
		}
	case <-time.After(time.Second):
		t.Fatal("probe did not stop after cancellation")
	}
}

func TestProbeCountsDialFailures(t *testing.T) {
	wantErr := errors.New("dial failed")
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, wantErr }

	result := probeNode(t.Context(), "node.example.test:443", probeDialFunc(dial), nil)
	if result.Counter != nodeProbeAttempts || result.SuccessCounter != 0 || !errors.Is(result.LastError, wantErr) {
		t.Fatalf("probe result = %+v, want %d dial failures", result, nodeProbeAttempts)
	}
}

func TestProbeCountsTLSHandshakeTimeout(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) {
		conn, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		return conn, nil
	}

	result := probeNode(t.Context(), "node.example.test:443", probeDialFunc(dial), nil)
	var tlsErr *tlsHandshakeError
	if result.Counter != nodeProbeAttempts || result.SuccessCounter != 0 ||
		!errors.As(result.LastError, &tlsErr) || !errors.Is(tlsErr, context.DeadlineExceeded) {
		t.Fatalf("probe result = %+v, want one TLS handshake timeout", result)
	}
}

type probeDialFunc func(context.Context, string, string) (net.Conn, error)

func (f probeDialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}
