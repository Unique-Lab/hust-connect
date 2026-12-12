// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sort"
)

type indexedResource struct {
	policyRule
	start  uint32
	end    uint32
	maxEnd uint32
	order  int
}

// IPIndex is a balanced interval tree stored in address order. Each
// subslice's midpoint holds the maximum end address in that subtree.
type IPIndex []indexedResource

// TUNPrefixes covers the destinations of TCP and UDP resources. Port and
// protocol matches still happen per flow in the Router.
func (i IPIndex) TUNPrefixes() []netip.Prefix {
	var prefixes []netip.Prefix
	appendRange := func(start, end uint64) {
		for start <= end {
			width := min(bits.TrailingZeros32(uint32(start)), bits.Len64(end-start+1)-1)
			var packed [4]byte
			binary.BigEndian.PutUint32(packed[:], uint32(start))
			addr := netip.AddrFrom4(packed)
			prefixes = append(prefixes, netip.PrefixFrom(addr, 32-width))
			start += uint64(1) << width
		}
	}
	// Merge touching ranges before splitting them into aligned prefixes.
	var start, end uint64
	haveRange := false
	for j := range i {
		r := &i[j]
		switch r.Protocol {
		case "tcp", "udp", "all":
		default:
			continue
		}
		if haveRange && uint64(r.start) <= end+1 {
			end = max(end, uint64(r.end))
			continue
		}
		if haveRange {
			appendRange(start, end)
		}
		start, end, haveRange = uint64(r.start), uint64(r.end), true
	}
	if haveRange {
		appendRange(start, end)
	}
	return prefixes
}

// buildIPIndex consumes the rules in gateway order and sorts them in place.
func buildIPIndex(indexed IPIndex) IPIndex {
	for j := range indexed {
		indexed[j].order = j
	}
	sort.SliceStable(indexed, func(i, j int) bool { return indexed[i].start < indexed[j].start })
	indexed.build()
	return indexed
}

func (i IPIndex) build() uint32 {
	if len(i) == 0 {
		return 0
	}
	mid := len(i) / 2
	i[mid].maxEnd = max(i[mid].end, i[:mid].build(), i[mid+1:].build())
	return i[mid].maxEnd
}

func (i IPIndex) match(destination netip.Addr, s selector) (policyRule, bool) {
	if destination.Is4() {
		i.search(binary.BigEndian.Uint32(destination.AsSlice()), &s)
	}
	if s.best == nil {
		return policyRule{}, false
	}
	return *s.best, true
}

func (i IPIndex) search(ip uint32, s *selector) {
	if len(i) == 0 || i[0].start > ip {
		return
	}
	mid := len(i) / 2
	r := &i[mid]
	if r.maxEnd < ip {
		return
	}
	i[:mid].search(ip, s)
	if r.start <= ip && ip <= r.end {
		s.consider(&r.policyRule, r.order, r.order, uint64(r.end)-uint64(r.start)+1)
	}
	i[mid+1:].search(ip, s)
}

// MatchTunnel preserves gateway order among rules for the same tunnel type.
func (i IPIndex) MatchTunnel(ip netip.Addr, network string, port int) (policyRule, bool) {
	return i.SelectTunnel(ip, network, port, nil)
}

// SelectTunnel checks address-overlapping rules and ranks protocol and port matches.
func (i IPIndex) SelectTunnel(ip netip.Addr, network string, port int, report func(Candidate)) (policyRule, bool) {
	return i.match(ip, selector{network: network, port: port, report: report})
}
