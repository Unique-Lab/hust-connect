// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"sort"
)

type indexedResource struct {
	resource IPResource
	start    uint32
	end      uint32
	order    int
}

type node struct {
	resource indexedResource
	maxEnd   uint32
	left     *node
	right    *node
}

type IPIndex struct {
	root *node
}

// TUNPrefixes covers the destinations of TCP and UDP resources. Port and
// protocol matches still happen per flow in the Router.
func (i *IPIndex) TUNPrefixes() []netip.Prefix {
	if i == nil {
		return nil
	}
	var ranges []indexedResource
	var collect func(*node)
	collect = func(n *node) {
		if n == nil {
			return
		}
		collect(n.left)
		switch n.resource.resource.Protocol {
		case "tcp", "udp", "all":
			ranges = append(ranges, n.resource)
		}
		collect(n.right)
	}
	collect(i.root)

	var prefixes []netip.Prefix
	for p := 0; p < len(ranges); {
		start, end := uint64(ranges[p].start), uint64(ranges[p].end)
		p++
		for p < len(ranges) && uint64(ranges[p].start) <= end+1 {
			end = max(end, uint64(ranges[p].end))
			p++
		}
		for start <= end {
			width := min(bits.TrailingZeros32(uint32(start)), bits.Len64(end-start+1)-1)
			var packed [4]byte
			binary.BigEndian.PutUint32(packed[:], uint32(start))
			addr := netip.AddrFrom4(packed)
			prefixes = append(prefixes, netip.PrefixFrom(addr, 32-width))
			start += uint64(1) << width
		}
	}
	return prefixes
}
func NewIPIndex(resources []IPResource) *IPIndex {
	indexed := make([]indexedResource, 0, len(resources))
	for order, resource := range resources {
		start, startOK := IPv4Uint32(resource.IPMin)
		end, endOK := IPv4Uint32(resource.IPMax)
		if !startOK || !endOK || start > end {
			continue
		}
		indexed = append(indexed, indexedResource{resource: resource, start: start, end: end, order: order})
	}
	sort.SliceStable(indexed, func(i, j int) bool { return indexed[i].start < indexed[j].start })
	return &IPIndex{root: build(indexed)}
}

func build(resources []indexedResource) *node {
	if len(resources) == 0 {
		return nil
	}
	middle := len(resources) / 2
	n := &node{resource: resources[middle]}
	n.left = build(resources[:middle])
	n.right = build(resources[middle+1:])
	n.maxEnd = n.resource.end
	if n.left != nil && n.left.maxEnd > n.maxEnd {
		n.maxEnd = n.left.maxEnd
	}
	if n.right != nil && n.right.maxEnd > n.maxEnd {
		n.maxEnd = n.right.maxEnd
	}
	return n
}

type ipMatch struct {
	network  string
	port     int
	l3Only   bool
	report   func(Candidate)
	best     *indexedResource
	bestRank SelectionRank
}

func (i *IPIndex) match(destination net.IP, match ipMatch) (IPResource, bool) {
	ip, ok := IPv4Uint32(destination)
	if !ok || i == nil || i.root == nil {
		return IPResource{}, false
	}
	i.root.match(ip, &match)
	if match.best == nil {
		return IPResource{}, false
	}
	return match.best.resource, true
}

func (n *node) match(ip uint32, match *ipMatch) {
	if n.maxEnd < ip {
		return
	}
	if n.left != nil && n.left.maxEnd >= ip {
		n.left.match(ip, match)
	}
	resource := &n.resource
	if resource.start <= ip && ip <= resource.end {
		match.consider(resource)
	}
	if resource.start <= ip && n.right != nil && n.right.maxEnd >= ip {
		n.right.match(ip, match)
	}
}

func (m *ipMatch) consider(indexed *indexedResource) {
	resource := &indexed.resource
	result := matchProtocolPort(resource.Protocol, resource.PortMin, resource.PortMax, m.network, m.port)
	rank := selectionRank(m.network, resource.EnableTCPPrefL3, indexed.order)
	if m.l3Only && m.network == "tcp" && !resource.EnableTCPPrefL3 {
		return
	}
	if m.report != nil {
		m.report(Candidate{
			TraceID: resource.TraceID, Protocol: resource.Protocol, PortMin: resource.PortMin, PortMax: resource.PortMax,
			IPWidth: uint64(indexed.end) - uint64(indexed.start) + 1, RuleOrder: indexed.order,
			Rank: rank, TCPPrefL3: resource.EnableTCPPrefL3, Result: result,
		})
	}
	if result == matched && (m.best == nil || rank.Before(m.bestRank)) {
		m.best, m.bestRank = indexed, rank
	}
}

func IPv4Uint32(ip net.IP) (uint32, bool) {
	ip = ip.To4()
	if ip == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip), true
}

// MatchTunnel preserves gateway order among rules for the same tunnel type.
func (i *IPIndex) MatchTunnel(ip net.IP, network string, port int) (IPResource, bool) {
	return i.SelectTunnel(ip, network, port, nil)
}

// SelectTunnel checks address-overlapping rules and ranks protocol and port matches.
func (i *IPIndex) SelectTunnel(ip net.IP, network string, port int, report func(Candidate)) (IPResource, bool) {
	return i.match(ip, ipMatch{network: network, port: port, report: report})
}
