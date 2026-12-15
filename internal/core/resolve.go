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
	"github.com/Unique-Lab/hust-connect/internal/log"
)

type Router struct {
	stack  vpnDialer
	policy policySnapshot
	direct func(context.Context, string, string) (net.Conn, error)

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
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	// A nonzero expiry marks a completed result in the cache.
	expiresAt time.Time
	ips       []netip.Addr
	err       error
}

// resolve accepts a normalized hostname and returns read-only shared answers.
func (r *Router) resolve(ctx context.Context, host, network string, port int) ([]netip.Addr, *DomainResource, error) {
	report, emit := traceCandidates(ctx, "domain", host)
	rule := r.policy.domain.SelectTunnel(host, network, port, report)
	emit()
	ips, err := r.resolveHost(ctx, host, rule, false)
	return ips, rule, err
}

// LookupTUNHost resolves before the client selects a transport or port. The
// synthetic reply only needs one usable IPv4. Never borrow that rule's
// addresses or privileges when selecting the route for a subsequent flow.
func (r *Router) LookupTUNHost(ctx context.Context, host string) ([]netip.Addr, bool, error) {
	host = dnsutil.NormalizeHostname(host)
	if host == "" {
		return nil, false, errors.New("invalid hostname")
	}
	var rule *DomainResource
choose:
	for candidate := range r.policy.domain.Match(host) {
		// Prefer live DNS over a static IPv6-only rule if no static IPv4 exists.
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
	ips, err := r.resolveHost(ctx, host, rule, true)
	return ips, rule != nil, err
}

func isCampusHost(host string) bool {
	return slices.ContainsFunc(campusDNSSuffixes, func(suffix string) bool {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	})
}

func (r *Router) resolveHost(ctx context.Context, host string, rule *DomainResource, forTUN bool) (answers []netip.Addr, retErr error) {
	source := "static"
	if log.RouteTraceEnabled(ctx) {
		var id string
		if rule != nil {
			id = rule.TraceID.String()
		}
		defer func() {
			sourceTag := strings.ReplaceAll(source, " ", "_")
			log.RouteTracef(ctx, "stage=resolve dns_source=%s host=%s resource=%s answers=%d result=%s", sourceTag, log.RouteTag(host), id, len(answers), dialResult(retErr))
		}()
	}
	if rule != nil && len(rule.Addresses) != 0 {
		return rule.Addresses, nil
	}

	var servers []gatewayDNS
	switch {
	case isCampusHost(host):
		source, servers = "campus DNS", r.campusDNS
	case rule != nil:
		source, servers = "gateway DNS", r.gateways
	default:
		source = "system DNS"
		if forTUN {
			host += "."
		}
		return r.system.LookupNetIP(ctx, "ip", host)
	}

	// The DNS source for a hostname is fixed whenever it enters this cache.
	ips, err := r.resolveCoordinated(ctx, host, func(ctx context.Context) ([]netip.Addr, error) {
		if len(servers) == 0 {
			return nil, fmt.Errorf("no %s server configured", source)
		}
		var failures []error
		for i := range servers {
			gateway := &servers[i]
			attempt := ctx
			cancel := func() {}
			if i+1 < len(servers) {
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
		return nil, fmt.Errorf("resolve %s via %s: %w", host, source, err)
	}
	return ips, nil
}

func (r *Router) resolveCoordinated(ctx context.Context, host string, lookup func(context.Context) ([]netip.Addr, error)) ([]netip.Addr, error) {
	r.resolutionMu.Lock()
	if r.resolutionClosed {
		r.resolutionMu.Unlock()
		return nil, net.ErrClosed
	}
	call := r.resolutions[host]
	if call != nil && !call.expiresAt.IsZero() {
		if time.Now().Before(call.expiresAt) {
			r.cacheHits++
			r.resolutionMu.Unlock()
			return call.ips, ctx.Err()
		}
		call = nil
	}
	if call == nil {
		r.cacheMisses++
		// The caller's trace survives while any waiter remains.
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
				// The detached lookup cannot publish its result after removal.
				if ctx.Err() == context.DeadlineExceeded {
					r.dnsFailed.Store(true)
				}
				delete(r.resolutions, host)
				call.cancel()
			}
		}
		r.resolutionMu.Unlock()
		return nil, ctx.Err()
	case <-call.done:
		return call.ips, call.err
	}
}

func (r *Router) runResolution(ctx context.Context, host string, call *sharedResolution, lookup func(context.Context) ([]netip.Addr, error)) {
	call.ips, call.err = lookup(ctx)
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
	r.dnsFailed.Store(call.err != nil && !dnsutil.IsNegativeAnswer(call.err))
	if call.err != nil || len(call.ips) == 0 {
		delete(r.resolutions, host)
		return
	}

	now := time.Now()
	call.expiresAt = now.Add(gatewayDNSCacheTTL)
	if !now.Before(r.resolutionSweep) {
		for name, entry := range r.resolutions {
			if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
				delete(r.resolutions, name)
			}
		}
		r.resolutionSweep = now.Add(2 * gatewayDNSCacheTTL)
	}
}

// Close seals admission before waiting. Even lookups detached by the
// last waiter must finish before the router releases its dependencies.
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

// Coalesced waiters do not create another lookup or consume a cached answer.
func (r *Router) dnsStats() (hits, misses uint64) {
	r.resolutionMu.Lock()
	defer r.resolutionMu.Unlock()
	return r.cacheHits, r.cacheMisses
}
