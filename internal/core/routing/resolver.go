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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/policy"
)

type Router struct {
	// Trace receives DNS and successful dial decisions. Set before serving.
	Trace func(host, stage, choice string)

	stack         Stack
	resourceIndex *policy.IPIndex
	direct        func(context.Context, string, string) (net.Conn, error)

	gateways     []gatewayDNS
	campusDNS    dnsRule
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

func (r *Router) resolve(ctx context.Context, host, network string, port int) ([]net.IP, *policy.Route, error) {
	host = policy.NormalizeHostname(host)
	_, rules, _ := r.domainIndex.Match(host)
	rule, matched := policy.MatchDomainTunnel(rules, network, port)
	var route *policy.Route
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
	host = policy.NormalizeHostname(host)
	_, rules, _ := r.domainIndex.Match(host)
	var rule policy.DomainResource
	if len(rules) != 0 {
		rule = rules[0]
	}
	ips, err := r.resolveHost(ctx, host, host+".", rule, len(rules) != 0)
	return ips, len(rules) != 0, err
}

func (r *Router) AllowsDomain(host, network string, port int) bool {
	_, rules, _ := r.domainIndex.Match(policy.NormalizeHostname(host))
	_, ok := policy.MatchDomainTunnel(rules, network, port)
	return ok
}

func (r *Router) resolveHost(ctx context.Context, host, systemHost string, rule policy.DomainResource, matched bool) ([]net.IP, error) {
	if matched && len(rule.Addresses) != 0 {
		r.trace(host, "dns", "static resource")
		// The cursor belongs to a policy rule, including for wildcard names.
		counter, _ := r.staticCursor.LoadOrStore(rule.Order, &atomic.Uint64{})
		offset := int((counter.(*atomic.Uint64).Add(1) - 1) % uint64(len(rule.Addresses)))
		ips := make([]net.IP, 0, len(rule.Addresses))
		ips = append(ips, rule.Addresses[offset:]...)
		ips = append(ips, rule.Addresses[:offset]...)
		log.Printf("resolve %s via static resource: %v", host, ips)
		return ips, nil
	}

	var source string
	var servers []gatewayDNS
	switch suffix := r.campusDNS.suffix; {
	case suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix)):
		source, servers = "campus DNS", r.campusDNS.servers
	case matched:
		source, servers = "gateway DNS", r.gateways
	default:
		r.trace(host, "dns", "system DNS")
		ips, err := r.system.LookupIP(ctx, "ip", systemHost)
		log.Printf("resolve %s via system DNS: addresses=%v error=%v", host, ips, err)
		return ips, err
	}
	r.trace(host, "dns", source)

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
				log.Printf("resolve %s via %s server %s: %v", host, source, gateway.server, ips)
				return ips, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err == nil {
				err = errors.New("no IPv4 addresses")
			}
			log.Printf("resolve %s via %s server %s failed: %v", host, source, gateway.server, err)
			failures = append(failures, fmt.Errorf("%s: %w", gateway.server, err))
		}
		return nil, errors.Join(failures...)
	})
	if err != nil {
		err = fmt.Errorf("resolve %s via %s: %w", host, source, err)
		log.Print(err)
		return nil, err
	}
	return slices.Clone(ips), nil
}

func (r *Router) trace(host, stage, choice string) {
	if r.Trace != nil {
		r.Trace(host, stage, choice)
	}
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
