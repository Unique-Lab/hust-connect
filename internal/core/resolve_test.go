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

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"golang.org/x/net/dns/dnsmessage"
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
	ips, err := lookupIPWithTCPFallback(context.Background(), "slow.example", udp, tcp, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("lookupIPWithTCPFallback() error = %v", err)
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

	ips, err := lookupIPWithTCPFallback(context.Background(), "fast.example", udp, tcp, time.Second)
	if err != nil || len(ips) != 1 || ips[0] != want {
		t.Fatalf("lookup result = %v, err=%v", ips, err)
	}
	select {
	case <-tcpCalled:
		t.Fatal("TCP lookup started for a fast UDP response")
	default:
	}
}

func TestLookupIPWithTCPFallbackStartsImmediatelyOnUDPFailure(t *testing.T) {
	want := netip.MustParseAddr("192.0.2.12")
	udp := func(context.Context, string) ([]netip.Addr, error) {
		return nil, errors.New("UDP unavailable")
	}
	tcp := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{want}, nil
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ips, err := lookupIPWithTCPFallback(ctx, "failed.example", udp, tcp, time.Hour)
	if err != nil || len(ips) != 1 || ips[0] != want {
		t.Fatalf("lookup result = %v, err=%v", ips, err)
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
	c := &Connection{control: &atrust.Control{}, router: r, transport: &atrust.DataPlane{}}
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
		r.vpn = &dnsTestStack{noRecords: empty}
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

func TestShouldHandleTUNDNSReusesDomainIndexWithoutWideningCampusHost(t *testing.T) {
	gatewayIP := netip.MustParseAddr("192.0.2.40")
	campusIP := netip.MustParseAddr("192.0.2.41")
	staticIP := netip.MustParseAddr("192.0.2.42")
	systemIP := netip.MustParseAddr("198.51.100.43")

	r := newRouter(nil, nil, DomainResources{
		"plain.example":  {{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "plain"}}},
		".wild.example":  {{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "wild"}}},
		"static.example": {{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "static"}, Addresses: []netip.Addr{staticIP}}},
	}, nil)
	defer r.Close()

	var usedCampus, usedGateway int
	r.campusDNS = []gatewayDNS{{server: "campus", udp: func(context.Context, string) ([]netip.Addr, error) {
		usedCampus++
		return []netip.Addr{campusIP}, nil
	}}}
	r.gateways = []gatewayDNS{{server: "gateway", udp: func(context.Context, string) ([]netip.Addr, error) {
		usedGateway++
		return []netip.Addr{gatewayIP}, nil
	}}}
	r.system = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return testDNSAnswers(systemIP), nil
	}}

	for _, tc := range []struct {
		host   string
		tunDNS bool
		campus bool
	}{
		{"service.hust.edu.cn.", true, true},
		{"PLAIN.EXAMPLE.", true, false},
		{"sub.wild.example", true, false},
		{"static.example", true, false},
		{"wild.example", false, false},
		{"ordinary.example.org", false, false},
		{"", false, false},
	} {
		if got := r.ShouldHandleTUNDNS(tc.host); got != tc.tunDNS {
			t.Fatalf("ShouldHandleTUNDNS(%q) = %t, want %t", tc.host, got, tc.tunDNS)
		}
		if got := isCampusHost(tc.host); tc.host != "service.hust.edu.cn." && got != tc.campus {
			t.Fatalf("isCampusHost(%q) = %t, want %t", tc.host, got, tc.campus)
		}
	}
	if !isCampusHost("service.hust.edu.cn") {
		t.Fatal("expected normalized fixed campus suffix to remain campus host")
	}

	// Resolver selection remains independent: static -> staticIP, fixed suffix -> campus DNS,
	// other matched rules -> gateway DNS, unmatched -> system DNS.
	for _, tc := range []struct {
		host   string
		wantIP netip.Addr
		domain bool
	}{
		{"static.example", staticIP, true},
		{"service.hust.edu.cn", campusIP, false},
		{"plain.example", gatewayIP, true},
		{"sub.wild.example", gatewayIP, true},
		{"ordinary.example.org", systemIP, false},
	} {
		ips, domain, err := r.LookupTUNHost(t.Context(), tc.host)
		if err != nil || domain != tc.domain || len(ips) != 1 || ips[0] != tc.wantIP {
			t.Fatalf("LookupTUNHost(%q) = (%v, %t, %v), want (%s, %t, nil)",
				tc.host, ips, domain, err, tc.wantIP, tc.domain)
		}
	}
	if usedCampus != 1 || usedGateway != 2 {
		t.Fatalf("resolver calls campus=%d gateway=%d, want 1 and 2", usedCampus, usedGateway)
	}
}

func TestLookupAWithTTLFollowsCNAMEChainAndCapsAt60s(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cnameTTL uint32
		aTTL     uint32
		wantTTL  time.Duration
	}{
		{"cname shorter", 12, 120, 12 * time.Second},
		{"a shorter", 90, 7, 7 * time.Second},
		{"both capped at 60s", 300, 180, gatewayDNSCacheTTL},
		{"zero ttl", 30, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := lookupAWithTTL(func(_ context.Context, wire []byte) ([]byte, error) {
				var m dnsmessage.Message
				if err := m.Unpack(wire); err != nil {
					return nil, err
				}
				m.Response = true
				alias := dnsmessage.MustNewName("alias.example.")
				m.Answers = []dnsmessage.Resource{
					{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: tc.cnameTTL}, Body: &dnsmessage.CNAMEResource{CNAME: alias}},
					{Header: dnsmessage.ResourceHeader{Name: alias, Class: dnsmessage.ClassINET, TTL: tc.aTTL}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 15}}},
				}
				return m.Pack()
			})
			ans, err := lookup(t.Context(), "host.example.")
			if err != nil || len(ans.ips) != 1 || ans.ttl != tc.wantTTL {
				t.Fatalf("got (%+v, %v), want ttl=%s", ans, err, tc.wantTTL)
			}
		})
	}
}

func TestResolverZeroTTLCoalescesWithoutCaching(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &Router{}
		defer r.Close()
		calls := 0
		release := make(chan struct{})
		lookup := func(ctx context.Context) (dnsAnswer, error) {
			calls++
			if calls == 1 {
				<-release
			}
			return dnsAnswer{ips: []netip.Addr{netip.MustParseAddr("192.0.2.21")}, ttl: 0}, nil
		}
		done := make(chan error, 2)
		for range 2 {
			go func() {
				_, err := r.resolveCoordinatedAnswer(t.Context(), "zero.example", lookup)
				done <- err
			}()
		}
		synctest.Wait()
		close(release)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		if calls != 1 {
			t.Fatalf("concurrent zero-TTL calls = %d, want 1", calls)
		}
		if len(r.resolutions) != 0 {
			t.Fatal("zero-TTL answer remained cached")
		}
		if _, err := r.resolveCoordinatedAnswer(t.Context(), "zero.example", lookup); err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("subsequent zero-TTL call reused cache: calls=%d, want 2", calls)
		}
	})
}

func TestResolverTTLExpiryAndSharedTUNToDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRouter(nil, nil, DomainResources{
			"shared.example": {{policyRule: policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "vpn"}}},
		}, nil)
		defer r.Close()
		calls := 0
		r.gateways = []gatewayDNS{{
			server: "gw",
			udpTTL: func(context.Context, string) (dnsAnswer, error) {
				calls++
				return dnsAnswer{ips: []netip.Addr{netip.MustParseAddr("192.0.2.33")}, ttl: 5 * time.Second}, nil
			},
		}}

		// TUN lookup populates cache; subsequent dial reuses cached result.
		ips, domain, remaining, err := r.LookupTUNHostWithTTL(t.Context(), "shared.example")
		if err != nil || !domain || len(ips) != 1 || remaining <= 0 || remaining > 5*time.Second {
			t.Fatalf("first lookup = (%v, %t, %s, %v)", ips, domain, remaining, err)
		}
		rule := r.policy.domain.SelectTunnel("shared.example", "tcp", 443)
		if _, err := r.resolveHost(t.Context(), "shared.example", rule, false); err != nil {
			t.Fatal(err)
		}
		if calls != 1 {
			t.Fatalf("expected TUN and dial to share cached result, calls=%d", calls)
		}

		time.Sleep(6 * time.Second)
		synctest.Wait()
		if _, _, _, err := r.LookupTUNHostWithTTL(t.Context(), "shared.example"); err != nil {
			t.Fatal(err)
		}
		if calls != 2 {
			t.Fatalf("expected expired TTL to re-resolve once, calls=%d", calls)
		}
	})
}
