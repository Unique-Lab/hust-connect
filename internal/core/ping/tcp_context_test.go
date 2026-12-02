// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: MIT

package ping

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
	target := Target{Host: "node.example.test", Port: 443, Count: 1, Interval: time.Minute, Timeout: time.Minute}
	done := make(chan Result, 1)
	go func() { done <- Probe(ctx, target, dial, nil) }()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("probe never started its dial")
	}
	cancel()
	select {
	case result := <-done:
		if result != (Result{}) {
			t.Fatalf("cancelled probe result = %+v, want no completed attempt", result)
		}
	case <-time.After(time.Second):
		t.Fatal("probe did not stop after cancellation")
	}
}

func TestProbeCountsDialFailures(t *testing.T) {
	target := Target{Host: "node.example.test", Port: 443, Count: 3, Interval: time.Millisecond, Timeout: time.Second}
	wantErr := errors.New("dial failed")
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, wantErr }

	result := Probe(t.Context(), target, dial, nil)
	if result.Counter != target.Count || result.SuccessCounter != 0 || !errors.Is(result.LastError, wantErr) {
		t.Fatalf("probe result = %+v, want %d dial failures", result, target.Count)
	}
}

func TestProbeCountsTLSHandshakeTimeout(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	target := Target{Host: "node.example.test", Port: 443, Count: 1, Interval: time.Second, Timeout: 20 * time.Millisecond}
	dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }

	result := Probe(t.Context(), target, dial, nil)
	var tlsErr *TLSError
	if result.Counter != 1 || result.SuccessCounter != 0 ||
		!errors.As(result.LastError, &tlsErr) || !errors.Is(tlsErr, context.DeadlineExceeded) {
		t.Fatalf("probe result = %+v, want one TLS handshake timeout", result)
	}
}
