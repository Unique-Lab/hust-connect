// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type Router struct {
	stack         Stack
	resourceIndex *policy.IPIndex
	direct        func(context.Context, string, string) (net.Conn, error)

	gateways     []gatewayDNS
	system       *net.Resolver
	domainIndex  *policy.DomainIndex
	staticCursor sync.Map

	resolutionMu      sync.Mutex
	resolutions       map[string]*sharedResolution
	resolutionClosed  bool
	activeResolutions atomic.Int64
	dnsCache          map[string]cachedResolution
	dnsCacheSweep     time.Time

	closeOnce sync.Once
}

type cachedResolution struct {
	ips       []net.IP
	expiresAt time.Time
}

type sharedResolution struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	ips     []net.IP
	err     error
}

func (r *Router) coordinationEntryCount() int {
	return int(r.activeResolutions.Load())
}

// resolve selects the domain rule before looking up addresses. Only requests
// without a matching domain rule use the system resolver. The Go resolver may
// satisfy names from the hosts file, but every gateway DNS exchange uses the VPN.
func (r *Router) resolve(ctx context.Context, host, network string, port int) ([]net.IP, *policy.Route, error) {
	host = policy.NormalizeHostname(host)
	_, rules, _ := r.domainIndex.Match(host)
	rule, ok := policy.MatchDomainTunnel(rules, network, port)
	if !ok {
		ips, err := r.system.LookupIP(ctx, "ip", host)
		return ips, nil, err
	}

	route := rule.Route(host)
	if len(rule.Addresses) != 0 {
		// The cursor belongs to a policy rule, including for wildcard names.
		counter, _ := r.staticCursor.LoadOrStore(rule.Order, &atomic.Uint64{})
		offset := int((counter.(*atomic.Uint64).Add(1) - 1) % uint64(len(rule.Addresses)))
		ips := make([]net.IP, 0, len(rule.Addresses))
		ips = append(ips, rule.Addresses[offset:]...)
		ips = append(ips, rule.Addresses[:offset]...)
		return ips, &route, nil
	}

	ips, err := r.resolveCoordinated(ctx, host, func(ctx context.Context) ([]net.IP, error) {
		if len(r.gateways) == 0 {
			return nil, errors.New("no gateway DNS server configured")
		}
		var failures []error
		for i := range r.gateways {
			gateway := &r.gateways[i]
			attempt := ctx
			cancel := func() {}
			if i+1 < len(r.gateways) {
				attempt, cancel = context.WithTimeout(ctx, gatewayDNSFailoverDelay)
			}
			ips, err := gateway.lookup(attempt, host+".")
			cancel()
			if len(ips) != 0 && err == nil {
				return ips, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err == nil {
				err = errors.New("no IPv4 addresses")
			}
			failures = append(failures, fmt.Errorf("%s: %w", gateway.server, err))
		}
		return nil, errors.Join(failures...)
	})
	if err != nil {
		return nil, &route, fmt.Errorf("resolve VPN domain %s: %w", host, err)
	}
	return slices.Clone(ips), &route, nil
}

func (r *Router) resolveCoordinated(ctx context.Context, host string, lookup func(context.Context) ([]net.IP, error)) ([]net.IP, error) {
	r.resolutionMu.Lock()
	if r.resolutionClosed {
		r.resolutionMu.Unlock()
		return nil, net.ErrClosed
	}
	if cached, ok := r.dnsCache[host]; ok && time.Now().Before(cached.expiresAt) {
		r.resolutionMu.Unlock()
		return cached.ips, ctx.Err()
	}
	call := r.resolutions[host]
	if call == nil {
		lookupCtx, cancel := context.WithCancel(context.Background())
		call = &sharedResolution{ctx: lookupCtx, cancel: cancel, done: make(chan struct{})}
		if r.resolutions == nil {
			r.resolutions = make(map[string]*sharedResolution)
		}
		r.resolutions[host] = call
		r.activeResolutions.Add(1)
		go r.runResolution(host, call, lookup)
	}
	call.waiters++
	r.resolutionMu.Unlock()

	select {
	case <-ctx.Done():
		r.releaseResolutionWaiter(host, call)
		return nil, ctx.Err()
	case <-call.done:
		return call.ips, call.err
	}
}

func (r *Router) runResolution(host string, call *sharedResolution, lookup func(context.Context) ([]net.IP, error)) {
	call.ips, call.err = lookup(call.ctx)
	r.resolutionMu.Lock()
	if r.resolutions[host] == call {
		delete(r.resolutions, host)
		if call.err == nil && len(call.ips) != 0 {
			r.cacheResolution(host, call.ips, time.Now())
		}
	}
	r.resolutionMu.Unlock()
	call.cancel()
	r.activeResolutions.Add(-1)
	close(call.done)
}

// cacheResolution runs under resolutionMu. Active use reclaims expired answers
// periodically, and Close clears the cache when the router is no longer needed.
func (r *Router) cacheResolution(host string, ips []net.IP, now time.Time) {
	if r.dnsCache == nil {
		r.dnsCache = make(map[string]cachedResolution)
	}
	if !now.Before(r.dnsCacheSweep) {
		for host, cached := range r.dnsCache {
			if !now.Before(cached.expiresAt) {
				delete(r.dnsCache, host)
			}
		}
		r.dnsCacheSweep = now.Add(2 * gatewayDNSCacheTTL)
	}
	r.dnsCache[host] = cachedResolution{ips: ips, expiresAt: now.Add(gatewayDNSCacheTTL)}
}

func (r *Router) releaseResolutionWaiter(host string, call *sharedResolution) {
	r.resolutionMu.Lock()
	if r.resolutions[host] == call {
		call.waiters--
		if call.waiters == 0 {
			delete(r.resolutions, host)
			call.cancel()
		}
	}
	r.resolutionMu.Unlock()
}

func (r *Router) Close() {
	r.closeOnce.Do(func() {
		r.resolutionMu.Lock()
		r.resolutionClosed = true
		r.dnsCache = nil
		for host, call := range r.resolutions {
			delete(r.resolutions, host)
			call.cancel()
		}
		r.resolutionMu.Unlock()
	})
}
