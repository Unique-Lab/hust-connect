// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"net"
)

type IPResource struct {
	TraceID         string
	IPMin           net.IP
	IPMax           net.IP
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
}

type DomainResource struct {
	TraceID         string
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
	AddrPretend     bool
	Order           int
	Addresses       []net.IP
}

// Route identifies the gateway application chosen for a single dial.
type Route struct {
	AppID, NodeGroupID, Host     string
	TraceID                      string
	EnableTCPPrefL3, AddrPretend bool
}

func (r IPResource) Route() Route {
	return Route{AppID: r.AppID, NodeGroupID: r.NodeGroupID, TraceID: r.TraceID, EnableTCPPrefL3: r.EnableTCPPrefL3}
}

func (r DomainResource) Route(host string) Route {
	return Route{AppID: r.AppID, NodeGroupID: r.NodeGroupID, TraceID: r.TraceID, EnableTCPPrefL3: r.EnableTCPPrefL3,
		Host: host, AddrPretend: r.AddrPretend}
}

type DomainResources map[string][]DomainResource

// SelectDomainTunnel uses aggregate order from DomainIndex as the tie-breaker.
func SelectDomainTunnel(resources []DomainResource, network string, port int, report func(Candidate)) (DomainResource, bool) {
	var best DomainResource
	var bestRank SelectionRank
	found := false
	for order, resource := range resources {
		result := matchProtocolPort(resource.Protocol, resource.PortMin, resource.PortMax, network, port)
		rank := selectionRank(network, resource.EnableTCPPrefL3, order)
		if report != nil {
			report(Candidate{
				TraceID: resource.TraceID, Protocol: resource.Protocol, PortMin: resource.PortMin, PortMax: resource.PortMax,
				RuleOrder: resource.Order, Rank: rank, TCPPrefL3: resource.EnableTCPPrefL3, Result: result,
			})
		}
		if result != matched {
			continue
		}
		if report == nil && rank.TunnelPriority == 0 {
			return resource, true
		}
		if !found || rank.Before(bestRank) {
			best, bestRank, found = resource, rank, true
		}
	}
	return best, found
}

type Candidate struct {
	TraceID          string
	Protocol         string
	PortMin, PortMax int
	IPWidth          uint64
	RuleOrder        int
	Rank             SelectionRank
	TCPPrefL3        bool
	Result           string
}

func (c Candidate) Matched() bool { return c.Result == matched }

type SelectionRank struct {
	TunnelPriority int
	Order          int
}

func (r SelectionRank) Before(other SelectionRank) bool {
	return r.TunnelPriority < other.TunnelPriority || r.TunnelPriority == other.TunnelPriority && r.Order < other.Order
}

func selectionRank(network string, tcpPrefL3 bool, order int) SelectionRank {
	rank := SelectionRank{Order: order}
	if network == "tcp" && tcpPrefL3 {
		rank.TunnelPriority = 1
	}
	return rank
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
