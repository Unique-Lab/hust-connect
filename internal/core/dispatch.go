// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"net"
	"sort"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type routeKind string

const (
	routeDirect routeKind = "direct"
	routeTCP    routeKind = "atrust_tcp"
	routeL3     routeKind = "atrust_l3"
	routeReject routeKind = "reject"
)

type routeDecision struct {
	kind     routeKind
	reason   string
	resource Route
	reject   error
}

func (r *Router) vpnDecision(protocol, matchSource string, route Route) routeDecision {
	decision := routeDecision{kind: routeL3, reason: matchSource, resource: route}
	if protocol == "tcp" && !route.EnableTCPPrefL3 {
		decision.kind = routeTCP
	}
	return decision
}

func (r *Router) dispatch(ctx context.Context, decision routeDecision, network, address string, ip net.IP, port int) (conn net.Conn, err error) {
	if log.RouteTraceEnabled(ctx) {
		start := time.Now()
		resourceTag := decision.resource.TraceID
		if resourceTag == "" && decision.resource.AppID != "" {
			resourceTag = log.RouteTag(decision.resource.AppID)
		}
		var family int
		if ip.To4() != nil {
			family = 4
		} else if ip.To16() != nil {
			family = 6
		}
		log.RouteTracef(ctx, "stage=decision transport=%s reason=%s resource=%s target=%s family=%d", decision.kind, decision.reason, resourceTag, log.RouteTag(address), family)
		defer func() {
			log.RouteTracef(ctx, "stage=execute transport=%s result=%s elapsed_us=%d", decision.kind, dialResult(err), time.Since(start).Microseconds())
		}()
	}
	switch decision.kind {
	case routeDirect:
		return r.direct(ctx, network, address)
	case routeTCP:
		return r.stack.DialTCPTunnel(ctx, &net.TCPAddr{IP: ip.To4(), Port: port}, decision.resource)
	case routeL3:
		switch network {
		case "tcp", "tcp4", "tcp6":
			return r.stack.DialL3TCP(ctx, &net.TCPAddr{IP: ip.To4(), Port: port}, decision.resource)
		default:
			return r.stack.DialUDP(ctx, &net.UDPAddr{IP: ip.To4(), Port: port}, decision.resource)
		}
	case routeReject:
		return nil, decision.reject
	default:
		panic("unknown route decision")
	}
}

func dialResult(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return "timeout"
		}
		return "error"
	}
}

const candidateTraceLimit = 32

// traceCandidates keeps the best-ranked matches visible even for large policies.
// Rejected candidates follow matching candidates and do not have a pick order.
func traceCandidates(ctx context.Context, source, target string) (func(Candidate), func()) {
	if !log.RouteTraceEnabled(ctx) {
		return nil, func() {}
	}
	targetTag := log.RouteTag(target)
	var candidates []Candidate
	var total, matches int
	report := func(candidate Candidate) {
		total++
		if candidate.Matched() {
			matches++
		}
		position := sort.Search(len(candidates), func(i int) bool {
			other := candidates[i]
			if candidate.Matched() != other.Matched() {
				return candidate.Matched()
			}
			return candidate.Rank.Before(other.Rank)
		})
		if position >= candidateTraceLimit {
			return
		}
		if len(candidates) < candidateTraceLimit {
			candidates = append(candidates, Candidate{})
		}
		copy(candidates[position+1:], candidates[position:])
		candidates[position] = candidate
	}
	return report, func() {
		log.RouteTracef(ctx, "stage=match rule_kind=%s target=%s checked=%d matched=%d omitted=%d", source, targetTag, total, matches, total-len(candidates))
		for i, candidate := range candidates {
			pickOrder := -1
			if candidate.Matched() {
				pickOrder = i
			}
			protocol := candidate.Protocol
			switch protocol {
			case "tcp", "udp", "icmp", "all":
			default:
				protocol = "other"
			}
			log.RouteTracef(ctx, "stage=candidate rule_kind=%s target=%s resource=%s result=%s rule_order=%d match_order=%d tcp_pref_l3=%t tunnel_priority=%d pick_order=%d protocol=%s port_min=%d port_max=%d ip_width=%d",
				source, targetTag, candidate.TraceID, candidate.Result, candidate.RuleOrder, candidate.Rank.Order, candidate.TCPPrefL3, candidate.Rank.TunnelPriority, pickOrder,
				protocol, candidate.PortMin, candidate.PortMax, candidate.IPWidth)
		}
	}
}
