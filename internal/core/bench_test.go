// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
)

type failFirstVPN struct {
	failAddr netip.Addr
}

func (f failFirstVPN) DialTCP(_ context.Context, dst netip.AddrPort, _ atrust.TCPRoute) (net.Conn, error) {
	if dst.Addr() == f.failAddr {
		return nil, errors.New("simulated dial failure")
	}
	return nil, nil
}

func (failFirstVPN) QueryDNS(context.Context, netip.Addr, atrust.L3Route, []byte) ([]byte, error) {
	return nil, nil
}

func BenchmarkRouteDialVariants(b *testing.B) {
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	rule := policyRule{Protocol: "tcp", PortMin: 443, PortMax: 443, AppID: "vpn"}

	b.Run("SingleAddrDomain", func(b *testing.B) {
		r := newRouter(discardVPN{}, nil, DomainResources{
			"single.example": {{policyRule: rule, Addresses: []netip.Addr{ip1}}},
		}, nil)
		defer r.Close()
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.dialContext(ctx, "tcp", "single.example:443"); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("MultiAddrFirstSuccess", func(b *testing.B) {
		r := newRouter(discardVPN{}, nil, DomainResources{
			"multi.example": {{policyRule: rule, Addresses: []netip.Addr{ip1, ip2}}},
		}, nil)
		defer r.Close()
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.dialContext(ctx, "tcp", "multi.example:443"); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("MultiAddrFailover", func(b *testing.B) {
		r := newRouter(failFirstVPN{failAddr: ip1}, nil, DomainResources{
			"failover.example": {{policyRule: rule, Addresses: []netip.Addr{ip1, ip2}}},
		}, nil)
		defer r.Close()
		ctx := b.Context()
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.dialContext(ctx, "tcp", "failover.example:443"); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkResolveCache(b *testing.B) {
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	okLookup := func(context.Context) ([]netip.Addr, error) {
		return want, nil
	}

	b.Run("WarmHit", func(b *testing.B) {
		r := &Router{}
		defer r.Close()
		ctx := b.Context()
		if _, err := r.resolveCoordinated(ctx, "warm.example", okLookup); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			got, err := r.resolveCoordinated(ctx, "warm.example", okLookup)
			if err != nil || len(got) == 0 {
				b.Fatal(err)
			}
		}
	})

	b.Run("ColdUniqueHost", func(b *testing.B) {
		r := &Router{}
		defer r.Close()
		ctx := b.Context()
		hosts := make([]string, 4096)
		for i := range hosts {
			hosts[i] = fmt.Sprintf("h-%d.example", i)
		}
		b.ReportAllocs()
		b.ResetTimer()
		i := 0
		for b.Loop() {
			host := hosts[i%len(hosts)]
			i++
			got, err := r.resolveCoordinated(ctx, host, okLookup)
			if err != nil || len(got) == 0 {
				b.Fatal(err)
			}
		}
	})

	b.Run("TTLExpiredRefresh", func(b *testing.B) {
		r := &Router{}
		defer r.Close()
		ctx := b.Context()
		expired := time.Now().Add(-time.Second)
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			b.StopTimer()
			r.resolutionMu.Lock()
			if r.resolutions == nil {
				r.resolutions = make(map[string]*sharedResolution)
			}
			r.resolutions["ttl.example"] = &sharedResolution{ips: want, expiresAt: expired}
			r.resolutionMu.Unlock()
			b.StartTimer()

			got, err := r.resolveCoordinated(ctx, "ttl.example", okLookup)
			if err != nil || len(got) == 0 {
				b.Fatal(err)
			}
		}
	})

	b.Run("ParallelSameNameWarm", func(b *testing.B) {
		r := &Router{}
		defer r.Close()
		ctx := b.Context()
		if _, err := r.resolveCoordinated(ctx, "shared.example", okLookup); err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				got, err := r.resolveCoordinated(ctx, "shared.example", okLookup)
				if err != nil || len(got) == 0 {
					b.Fatal(err)
				}
			}
		})
	})
}
