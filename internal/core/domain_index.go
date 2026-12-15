// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "iter"

type DomainIndex struct {
	bySuffix map[string][]*DomainResource
	maxWidth int
}

// The parser appends freshly decoded rules to canonical keys in gateway order.
// The index takes ownership of that map for the lifetime of the session.
func newDomainIndex(resources DomainResources) DomainIndex {
	index := DomainIndex{bySuffix: resources}
	for key := range resources {
		index.maxWidth = max(index.maxWidth, len(key))
	}
	return index
}

// Match yields rules from longest to shortest matching suffix. Keys with a
// leading dot are wildcard suffixes and keep their position before plain keys.
func (i DomainIndex) Match(host string) iter.Seq[*DomainResource] {
	return func(yield func(*DomainResource) bool) {
		for pos := max(0, len(host)-i.maxWidth); pos < len(host); pos++ {
			if pos == 0 || host[pos] == '.' || host[pos-1] == '.' {
				for _, rule := range i.bySuffix[host[pos:]] {
					if !yield(rule) {
						return
					}
				}
			}
		}
	}
}
