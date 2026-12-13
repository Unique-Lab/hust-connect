// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
)

func TestResolverReleasesCoordinationEntry(t *testing.T) {
	resolver := testDNSResolver(failingLookup, failingLookup)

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
		host:      {ips: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, expiresAt: expired},
		staleHost: {ips: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, expiresAt: expired},
	}}

	want := netip.MustParseAddr("192.0.2.3")
	lookupCalls := 0
	lookup := func(context.Context) ([]netip.Addr, error) {
		lookupCalls++
		return []netip.Addr{want}, nil
	}
	for range 2 {
		got, err := r.resolveCoordinated(t.Context(), host, lookup)
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("resolve = %v, %v; want %v", got, err, want)
		}
	}
	if hits, misses := r.dnsStats(); hits != 1 || misses != 1 {
		t.Fatalf("hits=%d misses=%d", hits, misses)
	}
	if lookupCalls != 1 {
		t.Fatalf("lookups = %d, want 1", lookupCalls)
	}
	if _, exists := r.resolutions[staleHost]; exists {
		t.Fatal("sweep kept expired answer")
	}
}

func TestResolverWaiterCancellation(t *testing.T) {
	for _, cancelLeader := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			r := &Router{}
			defer r.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			leader, waiter := ctx, t.Context()
			if !cancelLeader {
				leader, waiter = waiter, leader
			}
			release := make(chan struct{})
			want := netip.MustParseAddr("192.0.2.20")
			calls := 0
			lookup := func(ctx context.Context) ([]netip.Addr, error) {
				calls++
				select {
				case <-release:
					return []netip.Addr{want}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			var canceled, resolved bool
			resolve := func(c context.Context) {
				ips, err := r.resolveCoordinated(c, "shared.example", lookup)
				if c == ctx {
					canceled = errors.Is(err, context.Canceled)
				} else {
					resolved = err == nil && len(ips) > 0 && ips[0] == want
				}
			}
			go resolve(leader)
			synctest.Wait()
			go resolve(waiter)
			synctest.Wait()
			cancel()
			synctest.Wait()
			if !canceled || resolved {
				t.Fatal("only the canceled caller should have returned")
			}
			close(release)
			synctest.Wait()
			if calls != 1 || !resolved {
				t.Fatal("remaining caller did not receive the shared result")
			}
		})
	}
}

func TestResolverLastWaiterCancelsLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Router{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		exited := false
		go func() {
			_, err := r.resolveCoordinated(ctx, "blocked.example", func(c context.Context) ([]netip.Addr, error) {
				<-c.Done()
				exited = true
				return nil, c.Err()
			})
			if !errors.Is(err, context.Canceled) {
				t.Errorf("canceled lookup: %v", err)
			}
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		if r.dnsFailed.Load() {
			t.Fatal("canceling a lookup reported DNS failure")
		}
		if !exited || len(r.resolutions) != 0 {
			t.Fatal("last waiter left a live lookup")
		}
	})
}

func TestLookupIPWithTCPFallbackHedgesSlowUDP(t *testing.T) {
	want := netip.MustParseAddr("192.0.2.10")
	udpCanceled := make(chan struct{})
	udp := func(ctx context.Context, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		close(udpCanceled)
		return nil, ctx.Err()
	}
	tcp := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{want}, nil
	}

	started := time.Now()
	ips, udpFailed, err := lookupIPWithTCPFallback(context.Background(), "slow.example", udp, tcp, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("lookupIPWithTCPFallback() error = %v", err)
	}
	if udpFailed {
		t.Fatal("slow UDP was hedged, not proven failed")
	}
	if len(ips) != 1 || ips[0] != want {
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
	want := netip.MustParseAddr("192.0.2.11")
	tcpCalled := make(chan struct{}, 1)
	udp := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{want}, nil
	}
	tcp := func(context.Context, string) ([]netip.Addr, error) {
		tcpCalled <- struct{}{}
		return nil, errors.New("unexpected TCP lookup")
	}

	ips, udpFailed, err := lookupIPWithTCPFallback(context.Background(), "fast.example", udp, tcp, time.Second)
	if err != nil || udpFailed || len(ips) != 1 || ips[0] != want {
		t.Fatalf("lookup result = %v, udpFailed=%v, err=%v", ips, udpFailed, err)
	}
	select {
	case <-tcpCalled:
		t.Fatal("TCP lookup started for a fast UDP response")
	default:
	}
}

func TestLookupIPWithTCPFallbackMarksUDPFailure(t *testing.T) {
	want := netip.MustParseAddr("192.0.2.12")
	udp := func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("UDP unavailable")
	}
	tcp := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{want}, nil
	}

	ips, udpFailed, err := lookupIPWithTCPFallback(context.Background(), "failed.example", udp, tcp, time.Second)
	if err != nil || !udpFailed || len(ips) != 1 || ips[0] != want {
		t.Fatalf("lookup result = %v, udpFailed=%v, err=%v", ips, udpFailed, err)
	}
}

func failingLookup(context.Context, string) ([]netip.Addr, error) {
	return nil, errors.New("DNS unavailable")
}

func testDNSResolver(udp, tcp lookupIPFunc) *Router {
	r := newRouter(nil, nil, DomainResources{"example": {{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443}}}}, nil)
	r.gateways = []gatewayDNS{{server: "test", udp: udp, tcp: tcp}}
	return r
}

func TestCloseJoinsResolverAndRejectsLateAnswer(t *testing.T) {
	r := &Router{}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := r.resolveCoordinated(t.Context(), "old.example", func(ctx context.Context) ([]netip.Addr, error) {
			close(started)
			<-ctx.Done()
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		})
		done <- err
	}()
	<-started
	r.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late result: %v", err)
	}
	if _, err := r.resolveCoordinated(t.Context(), "new.example", nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
}

func TestDNSHealthTracksLiveQueries(t *testing.T) {
	r := testDNSResolver(failingLookup, nil)
	defer r.Close()
	c := &Connection{control: &atrust.Control{}, data: dataSession{router: r, stack: &nodeStack{transport: &atrust.DataPlane{}}}}
	lookup := func(name string, want bool) {
		t.Helper()
		_, _, err := r.LookupTUNHost(t.Context(), name)
		if got := c.Health().DNSFailed; got != want {
			t.Fatalf("%s: DNSFailed=%v want %v, lookup=%v", name, got, want, err)
		}
	}
	server := "192.0.2.53"
	r.policy.ip = buildIPIndex(IPIndex{dnsResource(server, "udp")})
	live := func(empty bool) {
		r.stack = &dnsTestStack{noRecords: empty}
		r.gateways = r.newGatewayDNS(server)
	}
	live(true)
	lookup("empty.example", false)
	live(false)
	lookup("cached.example", false)
	r.gateways = []gatewayDNS{{server: server, udp: failingLookup}}
	lookup("down.example", true)
	lookup("cached.example", true)
	live(false)
	lookup("up.example", false)
}

func TestResolverLastWaiterDeadlineReportsFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Router{}
		defer r.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, err := r.resolveCoordinated(ctx, "blocked.example", func(c context.Context) ([]netip.Addr, error) {
			<-c.Done()
			return nil, c.Err()
		})
		if !errors.Is(err, context.DeadlineExceeded) || !r.dnsFailed.Load() {
			t.Fatalf("timeout not reported: %v", err)
		}
	})
}
