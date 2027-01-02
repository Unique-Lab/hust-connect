// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"net/netip"
	"sync/atomic"
)

// policyRule carries authorization and tunnel preference for a domain, IP range,
// or static IPv4 derived from a domain.
type policyRule struct {
	AppID, NodeGroupID string
	Protocol           string
	PortMin, PortMax   uint16
	EnableTCPPrefL3    bool
}

type DomainResource struct {
	policyRule
	AddrPretend bool

	Addresses []netip.Addr
	cursor    atomic.Uint64
}

type DomainResources map[string][]*DomainResource

func (r policyRule) matches(network string, port int) bool {
	return matchProtocolPort(r.Protocol, int(r.PortMin), int(r.PortMax), network, port)
}

// Match already yields rules in suffix and gateway order. Only a normal
// TCP rule can supersede an earlier L3 preference.
func (i DomainIndex) SelectTunnel(host, network string, port int) *DomainResource {
	var first *DomainResource
	for r := range i.Match(host) {
		if !r.matches(network, port) {
			continue
		}
		if network != "tcp" || !r.EnableTCPPrefL3 {
			return r
		}
		if first == nil {
			first = r
		}
	}
	return first
}

func matchProtocolPort(protocol string, minPort, maxPort int, network string, port int) bool {
	if protocol != network && protocol != "all" {
		return false
	}
	if network != "icmp" && (port < minPort || port > maxPort) {
		return false
	}
	return true
}
