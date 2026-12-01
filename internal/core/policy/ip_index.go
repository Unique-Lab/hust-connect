// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"encoding/binary"
	"net"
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

func (i *IPIndex) Match(destination net.IP, protocol string, port int) (IPResource, bool) {
	return i.match(destination, protocol, port, false, nil)
}

func (i *IPIndex) MatchLast(destination net.IP, protocol string, port int) (IPResource, bool) {
	return i.match(destination, protocol, port, true, nil)
}

func (i *IPIndex) MatchWhere(destination net.IP, protocol string, port int, accept func(IPResource) bool) (IPResource, bool) {
	return i.match(destination, protocol, port, false, accept)
}

func (i *IPIndex) MatchLastWhere(destination net.IP, protocol string, port int, accept func(IPResource) bool) (IPResource, bool) {
	return i.match(destination, protocol, port, true, accept)
}

func (i *IPIndex) match(destination net.IP, protocol string, port int, preferLast bool, accept func(IPResource) bool) (IPResource, bool) {
	ip, ok := IPv4Uint32(destination)
	if !ok || i == nil || i.root == nil {
		return IPResource{}, false
	}
	var best *indexedResource
	i.root.match(ip, protocol, port, preferLast, accept, &best)
	if best == nil {
		return IPResource{}, false
	}
	return best.resource, true
}

func (n *node) match(ip uint32, protocol string, port int, preferLast bool, accept func(IPResource) bool, best **indexedResource) {
	if n.maxEnd < ip {
		return
	}
	if n.left != nil && n.left.maxEnd >= ip {
		n.left.match(ip, protocol, port, preferLast, accept, best)
	}
	resource := &n.resource
	if resource.start <= ip && ip <= resource.end &&
		(resource.resource.Protocol == protocol || resource.resource.Protocol == "all") &&
		(protocol == "icmp" || resource.resource.PortMin <= port && port <= resource.resource.PortMax) &&
		(accept == nil || accept(resource.resource)) &&
		(*best == nil || (!preferLast && resource.order < (*best).order) || (preferLast && resource.order > (*best).order)) {
		*best = resource
	}
	if resource.start <= ip && n.right != nil && n.right.maxEnd >= ip {
		n.right.match(ip, protocol, port, preferLast, accept, best)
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
	if network == "tcp" {
		if rule, ok := i.MatchWhere(ip, network, port, func(r IPResource) bool { return !r.EnableTCPPrefL3 }); ok {
			return rule, true
		}
	}
	return i.Match(ip, network, port)
}
