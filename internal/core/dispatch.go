// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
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
	traceID  ruleID
	resource atrust.TCPRoute
}

func (r policyRule) vpnDecision(protocol, matchSource string) routeDecision {
	decision := routeDecision{
		kind:     routeL3,
		reason:   matchSource,
		traceID:  r.TraceID,
		resource: atrust.TCPRoute{AppID: r.AppID, NodeGroupID: r.NodeGroupID},
	}
	if protocol == "tcp" && !r.EnableTCPPrefL3 {
		decision.kind = routeTCP
	}
	return decision
}

func (r *Router) dispatch(ctx context.Context, decision routeDecision, network string, dst netip.AddrPort) (conn net.Conn, err error) {
	if log.RouteTraceEnabled(ctx) {
		start := time.Now()
		resourceTag := decision.traceID.String()
		if resourceTag == "" && decision.resource.AppID != "" {
			resourceTag = log.RouteTag(decision.resource.AppID)
		}
		family := 6
		if dst.Addr().Is4() {
			family = 4
		}
		log.RouteTracef(ctx, "stage=decision transport=%s reason=%s resource=%s target=%s family=%d", decision.kind, decision.reason, resourceTag, log.RouteTag(dst.String()), family)
		defer func() {
			log.RouteTracef(ctx, "stage=execute transport=%s result=%s elapsed_us=%d", decision.kind, dialResult(err), time.Since(start).Microseconds())
		}()
	}
	switch decision.kind {
	case routeDirect:
		return r.direct(ctx, network, dst.String())
	case routeTCP, routeL3:
		return r.stack.dialVPN(ctx, network, dst, decision)
	case routeReject:
		return nil, fmt.Errorf("VPN route for %s requires IPv4", decision.resource.Host)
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
				source, targetTag, candidate.TraceID, candidate.Result, candidate.RuleOrder, candidate.Rank.Order, candidate.EnableTCPPrefL3, candidate.Rank.TunnelPriority, pickOrder,
				protocol, candidate.PortMin, candidate.PortMax, candidate.IPWidth)
		}
	}
}
