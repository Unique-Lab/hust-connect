// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: MIT

package atrust

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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
	go func() { done <- probeNode(ctx, "node.example.test:443", probeDialFunc(dial), nil, true) }()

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

	result := probeNode(t.Context(), "node.example.test:443", probeDialFunc(dial), nil, true)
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

	result := probeNode(t.Context(), "node.example.test:443", probeDialFunc(dial), nil, true)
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

func TestSingleNodeStartupAndRefresh(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().String()
	catalog := nodeCatalog{groups: map[string]NodeGroup{"main": {WAN: []string{addr}}}}
	var attempts atomic.Int32
	c := &Control{underlayDialer: probeDialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		if attempts.Add(1) == 1 {
			return nil, errors.New("transient failure")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})}
	config := server.Client().Transport.(*http.Transport).TLSClientConfig
	nodes, _ := c.probeNodes(t.Context(), catalog, config, nil)
	if nodes["main"] != addr || attempts.Load() != 2 {
		t.Fatalf("startup should stop after first success: nodes=%v attempts=%d", nodes, attempts.Load())
	}
	before := attempts.Load()
	c.probeNodes(t.Context(), catalog, config, nodes)
	if got := attempts.Load() - before; got != nodeProbeAttempts {
		t.Fatalf("refresh attempts = %d", got)
	}
}
