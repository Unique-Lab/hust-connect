// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"fmt"
	"net/netip"
	"sync/atomic"
)

// ruleID identifies a compiled resource without storing a formatted string.
type ruleID struct {
	app, address, ip uint32
}

func (r ruleID) String() string {
	if r == (ruleID{}) {
		return ""
	}
	if r.ip != 0 {
		return fmt.Sprintf("a%d-r%d-ip%d", r.app, r.address, r.ip)
	}
	return fmt.Sprintf("a%d-r%d", r.app, r.address)
}

// policyRule carries the same authorization and tunnel preference for
// a domain, an IP range, and each static IPv4 derived from a domain.
type policyRule struct {
	TraceID            ruleID
	AppID, NodeGroupID string
	Protocol           string
	PortMin, PortMax   uint16
	EnableTCPPrefL3    bool
}

type DomainResource struct {
	policyRule
	AddrPretend bool
	Order       int
	Addresses   []netip.Addr
	cursor      atomic.Uint64
}

type DomainResources map[string][]*DomainResource

type selector struct {
	network string
	l3Only  bool
	port    int
	report  func(Candidate)
	best    *policyRule
	rank    SelectionRank
}

// Domain order is suffix specificity followed by gateway order. IP order is
// gateway order alone, independent of index traversal.
func (s *selector) consider(r *policyRule, order, ruleOrder int, width uint64) {
	if s.l3Only && s.network == "tcp" && !r.EnableTCPPrefL3 {
		return
	}
	result := matchProtocolPort(r.Protocol, int(r.PortMin), int(r.PortMax), s.network, s.port)
	rank := SelectionRank{Order: order}
	if s.network == "tcp" && r.EnableTCPPrefL3 {
		rank.TunnelPriority = 1
	}
	if s.report != nil {
		s.report(Candidate{policyRule: *r, IPWidth: width, RuleOrder: ruleOrder, Rank: rank, Result: result})
	}
	if result == matched && (s.best == nil || rank.Before(s.rank)) {
		s.best, s.rank = r, rank
	}
}

func (i DomainIndex) SelectTunnel(host, network string, port int, report func(Candidate)) *DomainResource {
	s := selector{network: network, port: port, report: report}
	var selected *DomainResource
	order := 0
	for r := range i.Match(host) {
		s.consider(&r.policyRule, order, r.Order, 0)
		order++
		if s.best == &r.policyRule {
			selected = r
		}
		if report == nil && s.best != nil && s.rank.TunnelPriority == 0 {
			break
		}
	}
	return selected
}

type Candidate struct {
	policyRule
	IPWidth   uint64
	RuleOrder int
	Rank      SelectionRank
	Result    string
}

func (c Candidate) Matched() bool { return c.Result == matched }

type SelectionRank struct {
	TunnelPriority int
	Order          int
}

func (r SelectionRank) Before(other SelectionRank) bool {
	return r.TunnelPriority < other.TunnelPriority || r.TunnelPriority == other.TunnelPriority && r.Order < other.Order
}

const matched = "matched"

func matchProtocolPort(protocol string, minPort, maxPort int, network string, port int) string {
	if protocol != network && protocol != "all" {
		return "protocol_mismatch"
	}
	if network != "icmp" && (port < minPort || port > maxPort) {
		return "port_mismatch"
	}
	return matched
}
