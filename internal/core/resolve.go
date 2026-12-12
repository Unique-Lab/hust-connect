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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type Router struct {
	stack  Stack
	policy policySnapshot
	direct func(context.Context, string, string) (net.Conn, error)

	gateways     []gatewayDNS
	campusDNS    []gatewayDNS
	system       *net.Resolver
	staticCursor sync.Map

	resolutionMu     sync.Mutex
	resolutions      map[string]*sharedResolution
	resolutionClosed bool
	resolutionSweep  time.Time
}

type sharedResolution struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	// A nonzero expiry marks a completed result in the cache.
	expiresAt time.Time
	ips       []net.IP
	err       error
}

func (r *Router) resolve(ctx context.Context, host, network string, port int) ([]net.IP, *Route, error) {
	host = NormalizeHostname(host)
	rules := r.policy.domain.Match(host)
	report, emit := traceCandidates(ctx, "domain", host)
	rule, matched := SelectDomainTunnel(rules, network, port, report)
	emit()
	var route *Route
	if matched {
		selected := rule.Route(host)
		route = &selected
	}
	ips, err := r.resolveHost(ctx, host, host, rule, matched)
	return ips, route, err
}

// LookupTUNHost resolves before the client selects a transport or port. The
// first domain rule supplies the DNS view. Each resulting flow matches again.
func (r *Router) LookupTUNHost(ctx context.Context, host string) ([]net.IP, bool, error) {
	host = NormalizeHostname(host)
	rules := r.policy.domain.Match(host)
	var rule DomainResource
	if len(rules) != 0 {
		rule = rules[0]
	}
	ips, err := r.resolveHost(ctx, host, host+".", rule, len(rules) != 0)
	return ips, len(rules) != 0, err
}

func isCampusHost(host string) bool {
	return slices.ContainsFunc(campusDNSSuffixes, func(suffix string) bool {
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	})
}

func (r *Router) resolveHost(ctx context.Context, host, systemHost string, rule DomainResource, matched bool) (answers []net.IP, retErr error) {
	source := "static"
	if log.RouteTraceEnabled(ctx) {
		defer func() {
			sourceTag := strings.ReplaceAll(source, " ", "_")
			log.RouteTracef(ctx, "stage=resolve dns_source=%s host=%s resource=%s answers=%d result=%s", sourceTag, log.RouteTag(host), rule.TraceID, len(answers), dialResult(retErr))
		}()
	}
	if matched && len(rule.Addresses) != 0 {
		// The cursor belongs to a policy rule, including for wildcard names.
		counter, _ := r.staticCursor.LoadOrStore(rule.Order, &atomic.Uint64{})
		offset := int((counter.(*atomic.Uint64).Add(1) - 1) % uint64(len(rule.Addresses)))
		ips := make([]net.IP, 0, len(rule.Addresses))
		ips = append(ips, rule.Addresses[offset:]...)
		ips = append(ips, rule.Addresses[:offset]...)
		return ips, nil
	}

	var servers []gatewayDNS
	switch {
	case isCampusHost(host):
		source, servers = "campus DNS", r.campusDNS
	case matched:
		source, servers = "gateway DNS", r.gateways
	default:
		source = "system DNS"
		return r.system.LookupIP(ctx, "ip", systemHost)
	}

	// The DNS source for a hostname is fixed whenever it enters this cache.
	ips, err := r.resolveCoordinated(ctx, host, func(ctx context.Context) ([]net.IP, error) {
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
	return slices.Clone(ips), nil
}

func (r *Router) resolveCoordinated(ctx context.Context, host string, lookup func(context.Context) ([]net.IP, error)) ([]net.IP, error) {
	r.resolutionMu.Lock()
	if r.resolutionClosed {
		r.resolutionMu.Unlock()
		return nil, net.ErrClosed
	}
	call := r.resolutions[host]
	if call != nil && !call.expiresAt.IsZero() {
		if time.Now().Before(call.expiresAt) {
			r.resolutionMu.Unlock()
			return call.ips, ctx.Err()
		}
		call = nil
	}
	if call == nil {
		// The caller's trace survives while any waiter remains.
		lookupCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &sharedResolution{cancel: cancel, done: make(chan struct{})}
		if r.resolutions == nil {
			r.resolutions = make(map[string]*sharedResolution)
		}
		r.resolutions[host] = call
		go r.runResolution(lookupCtx, host, call, lookup)
	}
	call.waiters++
	r.resolutionMu.Unlock()

	select {
	case <-ctx.Done():
		r.resolutionMu.Lock()
		if r.resolutions[host] == call && call.expiresAt.IsZero() {
			call.waiters--
			if call.waiters == 0 {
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

func (r *Router) runResolution(ctx context.Context, host string, call *sharedResolution, lookup func(context.Context) ([]net.IP, error)) {
	call.ips, call.err = lookup(ctx)
	call.cancel()
	r.resolutionMu.Lock()
	defer r.resolutionMu.Unlock()
	defer close(call.done)

	if r.resolutions[host] != call {
		return
	}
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

func (r *Router) Close() {
	r.resolutionMu.Lock()
	defer r.resolutionMu.Unlock()
	r.resolutionClosed = true
	for _, call := range r.resolutions {
		if call.expiresAt.IsZero() {
			call.cancel()
		}
	}
	clear(r.resolutions)
}
