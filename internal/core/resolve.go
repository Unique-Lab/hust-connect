// SPDX-FileCopyrightText: zju-connect authors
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
)

type Router struct {
	vpn       vpnDialer
	policy    policySnapshot
	direct    func(context.Context, string, string) (net.Conn, error)
	upstream  func(context.Context, string, string) (net.Conn, error)
	gateways  []gatewayDNS
	campusDNS []gatewayDNS
	system    *net.Resolver
	dnsFailed atomic.Bool

	resolutionMu           sync.Mutex
	cacheHits, cacheMisses uint64
	resolutionTasks        sync.WaitGroup
	resolutions            map[string]*sharedResolution
	resolutionClosed       bool
	resolutionSweep        time.Time
}

type sharedResolution struct {
	cancel    context.CancelFunc
	done      chan struct{}
	waiters   int
	expiresAt time.Time
	ips       []netip.Addr
	err       error
}

// LookupTUNHost resolves before the client selects a transport or port. The
// synthetic reply only needs one usable IPv4. Never borrow that rule's
// addresses or privileges when selecting the route for a subsequent flow.
func (r *Router) LookupTUNHost(ctx context.Context, host string) ([]netip.Addr, bool, error) {
	ips, domain, _, err := r.LookupTUNHostWithTTL(ctx, host)
	return ips, domain, err
}

func (r *Router) LookupTUNHostWithTTL(ctx context.Context, host string) ([]netip.Addr, bool, time.Duration, error) {
	host = dnsutil.NormalizeHostname(host)
	if host == "" {
		return nil, false, 0, errors.New("invalid hostname")
	}
	var rule *DomainResource
choose:
	for candidate := range r.policy.domain.Match(host) {
		if rule == nil || len(rule.Addresses) > 0 && len(candidate.Addresses) == 0 {
			rule = candidate
		}
		for _, ip := range candidate.Addresses {
			if ip.Is4() {
				rule = candidate
				break choose
			}
		}
	}
	ans, err := r.resolveHostWithTTL(ctx, host, rule, true)
	return ans.ips, rule != nil, ans.ttl, err
}

func isCampusHost(host string) bool {
	return slices.ContainsFunc(campusDNSSuffixes, func(suffix string) bool {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	})
}

// ShouldHandleTUNDNS reports whether a query should stay on the internal DNS
// path (fixed campus suffixes or any matched domain resource). Keep this
// separate from isCampusHost, which also governs resolver and upstream proxy selection.
func (r *Router) ShouldHandleTUNDNS(host string) bool {
	host = dnsutil.NormalizeHostname(host)
	if host == "" {
		return false
	}
	if isCampusHost(host) {
		return true
	}
	for range r.policy.domain.Match(host) {
		return true
	}
	return false
}

func (r *Router) resolveHost(ctx context.Context, host string, rule *DomainResource, forTUN bool) ([]netip.Addr, error) {
	ans, err := r.resolveHostWithTTL(ctx, host, rule, forTUN)
	return ans.ips, err
}

func (r *Router) resolveHostWithTTL(ctx context.Context, host string, rule *DomainResource, forTUN bool) (dnsAnswer, error) {
	if rule != nil && len(rule.Addresses) != 0 {
		return dnsAnswer{ips: rule.Addresses, ttl: 30 * time.Second}, nil
	}
	var source string
	var servers []gatewayDNS
	switch {
	case isCampusHost(host):
		source, servers = "campus DNS", r.campusDNS
	case rule != nil:
		source, servers = "gateway DNS", r.gateways
	default:
		if forTUN {
			host += "."
		}
		ips, err := r.system.LookupNetIP(ctx, "ip", host)
		return dnsAnswer{ips: ips, ttl: 30 * time.Second}, err
	}
	ans, err := r.resolveCoordinatedAnswer(ctx, host, func(ctx context.Context) (dnsAnswer, error) {
		return lookupServers(ctx, host+".", source, servers)
	})
	if err != nil {
		return dnsAnswer{}, fmt.Errorf("resolve %s via %s: %w", host, source, err)
	}
	return ans, nil
}

func lookupServers(ctx context.Context, host, source string, servers []gatewayDNS) (dnsAnswer, error) {
	if len(servers) == 0 {
		return dnsAnswer{}, fmt.Errorf("no %s server configured", source)
	}
	var failures []error
	for i := range servers {
		gateway := &servers[i]
		attempt := ctx
		cancel := func() {}
		if i+1 < len(servers) {
			attempt, cancel = context.WithTimeout(ctx, gatewayDNSFailoverDelay)
		}
		ans, err := gateway.lookupWithTTL(attempt, host)
		cancel()
		if len(ans.ips) != 0 && err == nil {
			return ans, nil
		}
		if ctx.Err() != nil {
			return dnsAnswer{}, ctx.Err()
		}
		if err == nil {
			err = errors.New("no IPv4 addresses")
		}
		failures = append(failures, fmt.Errorf("%s: %w", gateway.server, err))
	}
	return dnsAnswer{}, errors.Join(failures...)
}

func (r *Router) resolveCoordinated(ctx context.Context, host string, lookup func(context.Context) ([]netip.Addr, error)) ([]netip.Addr, error) {
	ans, err := r.resolveCoordinatedAnswer(ctx, host, func(ctx context.Context) (dnsAnswer, error) {
		ips, err := lookup(ctx)
		return dnsAnswer{ips: ips, ttl: gatewayDNSCacheTTL}, err
	})
	return ans.ips, err
}

func (r *Router) resolveCoordinatedAnswer(ctx context.Context, host string, lookup func(context.Context) (dnsAnswer, error)) (dnsAnswer, error) {
	r.resolutionMu.Lock()
	if r.resolutionClosed {
		r.resolutionMu.Unlock()
		return dnsAnswer{}, net.ErrClosed
	}
	call := r.resolutions[host]
	if call != nil && !call.expiresAt.IsZero() {
		now := time.Now()
		if now.Before(call.expiresAt) {
			r.cacheHits++
			remaining := time.Until(call.expiresAt)
			ips, err := call.ips, call.err
			r.resolutionMu.Unlock()
			if err := ctx.Err(); err != nil {
				return dnsAnswer{}, err
			}
			return dnsAnswer{ips: ips, ttl: remaining}, err
		}
		call = nil
	}
	if call == nil {
		r.cacheMisses++
		lookupCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &sharedResolution{cancel: cancel, done: make(chan struct{})}
		if r.resolutions == nil {
			r.resolutions = make(map[string]*sharedResolution)
		}
		r.resolutions[host] = call
		r.resolutionTasks.Go(func() { r.runResolution(lookupCtx, host, call, lookup) })
	}
	call.waiters++
	r.resolutionMu.Unlock()

	select {
	case <-ctx.Done():
		r.resolutionMu.Lock()
		if r.resolutions[host] == call && call.expiresAt.IsZero() {
			call.waiters--
			if call.waiters == 0 {
				if ctx.Err() == context.DeadlineExceeded {
					r.dnsFailed.Store(true)
				}
				delete(r.resolutions, host)
				call.cancel()
			}
		}
		r.resolutionMu.Unlock()
		return dnsAnswer{}, ctx.Err()
	case <-call.done:
		var remaining time.Duration
		if !call.expiresAt.IsZero() {
			remaining = max(0, time.Until(call.expiresAt))
		}
		return dnsAnswer{ips: call.ips, ttl: remaining}, call.err
	}
}

func (r *Router) runResolution(ctx context.Context, host string, call *sharedResolution, lookup func(context.Context) (dnsAnswer, error)) {
	ans, err := lookup(ctx)
	call.ips, call.err = ans.ips, err
	call.cancel()
	r.resolutionMu.Lock()
	defer r.resolutionMu.Unlock()
	defer close(call.done)
	if r.resolutionClosed {
		call.ips, call.err = nil, net.ErrClosed
		return
	}
	if r.resolutions[host] != call {
		return
	}
	negative := dnsutil.IsNegativeAnswer(call.err)
	r.dnsFailed.Store(call.err != nil && !negative)
	now := time.Now()
	if call.err != nil {
		if !negative {
			delete(r.resolutions, host)
			return
		}
		call.expiresAt = now.Add(15 * time.Second)
	} else if len(call.ips) == 0 {
		delete(r.resolutions, host)
		return
	} else if ans.ttl <= 0 {
		// TTL=0 coalesces in-flight callers without retaining a cache entry.
		delete(r.resolutions, host)
		return
	} else {
		call.expiresAt = now.Add(min(ans.ttl, gatewayDNSCacheTTL))
	}
	if !now.Before(r.resolutionSweep) {
		for name, entry := range r.resolutions {
			if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
				delete(r.resolutions, name)
			}
		}
		r.resolutionSweep = now.Add(2 * gatewayDNSCacheTTL)
	}
}

func (r *Router) Close() {
	r.resolutionMu.Lock()
	r.resolutionClosed = true
	for _, call := range r.resolutions {
		if call.expiresAt.IsZero() {
			call.cancel()
		}
	}
	clear(r.resolutions)
	r.resolutionMu.Unlock()
	r.resolutionTasks.Wait()
}

func (r *Router) dnsStats() (hits, misses uint64) {
	r.resolutionMu.Lock()
	defer r.resolutionMu.Unlock()
	return r.cacheHits, r.cacheMisses
}
