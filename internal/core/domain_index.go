// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"slices"
	"strings"
)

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

// Match returns rules from longest to shortest matching suffix. Keys with a
// leading dot are wildcard suffixes and keep their position before plain keys.
func (i DomainIndex) Match(host string) []*DomainResource {
	var rules []*DomainResource
	for pos := max(0, len(host)-i.maxWidth); pos < len(host); pos++ {
		if pos == 0 || host[pos] == '.' || host[pos-1] == '.' {
			matched := i.bySuffix[host[pos:]]
			if len(rules) == 0 {
				// Borrow the first match without exposing spare capacity to append.
				rules = slices.Clip(matched)
			} else {
				rules = append(rules, matched...)
			}
		}
	}
	return rules
}

func NormalizeHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
