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

// IPIndex uses one-based Fenwick blocks over start-sorted intervals.
// Entry j-1 holds the maximum end in [j-lowbit(j), j).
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
		indexed[j].maxEnd = indexed[j].end
	}
	sort.SliceStable(indexed, func(i, j int) bool { return indexed[i].start < indexed[j].start })
	for j := 1; j <= len(indexed); j++ {
		if parent := j + (j & -j); parent <= len(indexed) {
			indexed[parent-1].maxEnd = max(indexed[parent-1].maxEnd, indexed[j-1].maxEnd)
		}
	}
	return indexed
}

func (i IPIndex) MatchTunnel(destination netip.Addr, network string, port int) (policyRule, bool) {
	if !destination.Is4() {
		return policyRule{}, false
	}
	ip := binary.BigEndian.Uint32(destination.AsSlice())
	var best *indexedResource
	j := sort.Search(len(i), func(k int) bool { return i[k].start > ip })
	for j > 0 {
		r := &i[j-1]
		if r.maxEnd < ip {
			j &= j - 1 // Skip the entire block.
			continue
		}
		if r.end >= ip && r.matches(network, port) && (best == nil || r.precedes(best, network)) {
			best = r
		}
		j--
	}
	if best == nil {
		return policyRule{}, false
	}
	return best.policyRule, true
}

func (r *indexedResource) precedes(other *indexedResource, network string) bool {
	if network == "tcp" && r.EnableTCPPrefL3 != other.EnableTCPPrefL3 {
		return !r.EnableTCPPrefL3
	}
	return r.order < other.order
}
