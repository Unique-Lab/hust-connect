// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestResolverReleasesCoordinationEntry(t *testing.T) {
	failing := failingNetResolver()
	resolver := testDNSResolver(failing, failing)

	_, _, _ = resolver.resolve(context.Background(), "missing.example", "tcp", 443)
	if entries := len(resolver.resolutions); entries != 0 {
		t.Fatalf("coordination entries after Resolve = %d, want 0", entries)
	}
}

func TestResolverExpiresCachedAnswers(t *testing.T) {
	const host = "example"
	const staleHost = "stale.example"
	expired := time.Now().Add(-time.Second)
	r := &Router{resolutions: map[string]*sharedResolution{
		host:      {ips: []net.IP{{192, 0, 2, 1}}, expiresAt: expired},
		staleHost: {ips: []net.IP{{192, 0, 2, 2}}, expiresAt: expired},
	}}

	want := net.IP{192, 0, 2, 3}
	lookupCalls := 0
	lookup := func(context.Context) ([]net.IP, error) {
		lookupCalls++
		return []net.IP{want}, nil
	}
	for range 2 {
		got, err := r.resolveCoordinated(t.Context(), host, lookup)
		if err != nil || len(got) != 1 || !got[0].Equal(want) {
			t.Fatalf("resolve = %v, %v; want %v", got, err, want)
		}
	}
	if lookupCalls != 1 {
		t.Fatalf("lookups = %d, want 1", lookupCalls)
	}
	if _, exists := r.resolutions[staleHost]; exists {
		t.Fatal("sweep kept expired answer")
	}
}

func TestResolverRotatesConfiguredDNSAddresses(t *testing.T) {
	first := net.ParseIP("192.0.2.1")
	second := net.ParseIP("192.0.2.2")
	resolver := newRouter(nil, nil, DomainResources{"service.example": {{Protocol: "tcp", PortMin: 443, PortMax: 443, Addresses: []net.IP{first, second}}}}, nil)

	gotFirst, _, err := resolver.resolve(context.Background(), "service.example", "tcp", 443)
	if err != nil {
		t.Fatalf("first Resolve() error = %v", err)
	}
	gotSecond, _, err := resolver.resolve(context.Background(), "service.example", "tcp", 443)
	if err != nil {
		t.Fatalf("second Resolve() error = %v", err)
	}
	if !gotFirst[0].Equal(first) || !gotSecond[0].Equal(second) {
		t.Fatalf("rotated addresses = %s, %s, want %s, %s", gotFirst, gotSecond, first, second)
	}
}

func TestResolverWaitingCallerHonorsContext(t *testing.T) {
	started := make(chan struct{}, 1)
	blocking := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			select {
			case started <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	resolver := testDNSResolver(blocking, blocking)

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leaderDone := make(chan struct{})
	go func() {
		_, _, _ = resolver.resolve(leaderCtx, "blocked.example", "tcp", 443)
		close(leaderDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("leader DNS lookup did not start")
	}

	resolver.resolutionMu.Lock()
	inFlight := resolver.resolutions["blocked.example"]
	resolver.resolutionMu.Unlock()
	if inFlight == nil {
		t.Fatal("no tracked DNS lookup")
	}

	waiterCtx, cancelWaiter := context.WithCancel(context.Background())
	cancelWaiter()
	result := make(chan error, 1)
	go func() {
		_, _, err := resolver.resolve(waiterCtx, "blocked.example", "tcp", 443)
		result <- err
	}()

	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiting Resolve error = %v, want context.Canceled", err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("waiting Resolve did not stop after context cancellation")
	}

	cancelLeader()
	select {
	case <-leaderDone:
	case <-time.After(time.Second):
		t.Fatal("leader Resolve did not stop after context cancellation")
	}
	select {
	case <-inFlight.done:
	case <-time.After(time.Second):
		t.Fatal("shared DNS lookup did not exit")
	}
	if entries := len(resolver.resolutions); entries != 0 {
		t.Fatalf("coordination entries after cancellation = %d, want 0", entries)
	}
}

func TestResolverLeaderCancellationDoesNotCancelWaiter(t *testing.T) {
	resolver := &Router{}
	started := make(chan struct{})
	release := make(chan struct{})
	want := net.ParseIP("192.0.2.20")
	lookup := func(ctx context.Context) ([]net.IP, error) {
		close(started)
		select {
		case <-release:
			return []net.IP{want}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderResult := make(chan error, 1)
	go func() {
		_, err := resolver.resolveCoordinated(leaderCtx, "shared.example", lookup)
		leaderResult <- err
	}()
	<-started

	waiterResult := make(chan struct {
		ip  net.IP
		err error
	}, 1)
	unexpectedLookup := make(chan struct{}, 1)
	go func() {
		ip, err := resolver.resolveCoordinated(context.Background(), "shared.example", func(context.Context) ([]net.IP, error) {
			unexpectedLookup <- struct{}{}
			return nil, errors.New("waiter unexpectedly started a second lookup")
		})
		waiterResult <- struct {
			ip  net.IP
			err error
		}{ip: firstOrNil(ip), err: err}
	}()
	deadline := time.Now().Add(time.Second)
	for {
		resolver.resolutionMu.Lock()
		waiters := resolver.resolutions["shared.example"].waiters
		resolver.resolutionMu.Unlock()
		if waiters == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("waiter did not join the shared lookup")
		}
		time.Sleep(time.Millisecond)
	}

	cancelLeader()
	if err := <-leaderResult; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader error = %v, want context.Canceled", err)
	}
	close(release)
	result := <-waiterResult
	if result.err != nil || !result.ip.Equal(want) {
		t.Fatalf("waiter result = %s, %v, want %s, nil", result.ip, result.err, want)
	}
	select {
	case <-unexpectedLookup:
		t.Fatal("waiter unexpectedly started a second lookup")
	default:
	}
}

func TestLookupIPWithTCPFallbackHedgesSlowUDP(t *testing.T) {
	want := net.ParseIP("192.0.2.10")
	udpCanceled := make(chan struct{})
	udp := func(ctx context.Context, _, _ string) ([]net.IP, error) {
		<-ctx.Done()
		close(udpCanceled)
		return nil, ctx.Err()
	}
	tcp := func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{want}, nil
	}

	started := time.Now()
	ips, udpFailed, err := lookupIPWithTCPFallback(context.Background(), "slow.example", udp, tcp, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("lookupIPWithTCPFallback() error = %v", err)
	}
	if udpFailed {
		t.Fatal("slow UDP was hedged, not proven failed")
	}
	if len(ips) != 1 || !ips[0].Equal(want) {
		t.Fatalf("lookup result = %v, want %s", ips, want)
	}
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("hedged lookup took %s", elapsed)
	}
	select {
	case <-udpCanceled:
	case <-time.After(time.Second):
		t.Fatal("losing UDP lookup was not canceled")
	}
}

func TestLookupIPWithTCPFallbackKeepsFastUDP(t *testing.T) {
	want := net.ParseIP("192.0.2.11")
	tcpCalled := make(chan struct{}, 1)
	udp := func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{want}, nil
	}
	tcp := func(context.Context, string, string) ([]net.IP, error) {
		tcpCalled <- struct{}{}
		return nil, errors.New("unexpected TCP lookup")
	}

	ips, udpFailed, err := lookupIPWithTCPFallback(context.Background(), "fast.example", udp, tcp, time.Second)
	if err != nil || udpFailed || len(ips) != 1 || !ips[0].Equal(want) {
		t.Fatalf("lookup result = %v, udpFailed=%v, err=%v", ips, udpFailed, err)
	}
	select {
	case <-tcpCalled:
		t.Fatal("TCP lookup started for a fast UDP response")
	default:
	}
}

func TestLookupIPWithTCPFallbackMarksUDPFailure(t *testing.T) {
	want := net.ParseIP("192.0.2.12")
	udp := func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("UDP unavailable")
	}
	tcp := func(context.Context, string, string) ([]net.IP, error) {
		return []net.IP{want}, nil
	}

	ips, udpFailed, err := lookupIPWithTCPFallback(context.Background(), "failed.example", udp, tcp, time.Second)
	if err != nil || !udpFailed || len(ips) != 1 || !ips[0].Equal(want) {
		t.Fatalf("lookup result = %v, udpFailed=%v, err=%v", ips, udpFailed, err)
	}
}

func failingNetResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("DNS unavailable")
		},
	}
}

func firstOrNil(ips []net.IP) net.IP {
	if len(ips) == 0 {
		return nil
	}
	return ips[0]
}

func testDNSResolver(udp, tcp *net.Resolver) *Router {
	return &Router{gateways: []gatewayDNS{{server: "test", udp: udp, tcp: tcp}}, policy: newPolicySnapshot(0, nil, DomainResources{"example": {{Protocol: "tcp", PortMin: 443, PortMax: 443}}})}
}
