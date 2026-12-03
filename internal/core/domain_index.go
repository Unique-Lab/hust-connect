// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"maps"
	"slices"
	"sort"
	"strings"
)

type DomainIndex struct {
	bySuffix map[string][]DomainResource
	maxWidth int
}

func NewDomainIndex(resources DomainResources) DomainIndex {
	index := DomainIndex{bySuffix: make(map[string][]DomainResource, len(resources))}
	// Visiting source keys in order gives aliases with the same rule order a
	// reproducible tie-breaker.
	for _, domain := range slices.Sorted(maps.Keys(resources)) {
		key := NormalizeHostname(domain)
		if strings.HasPrefix(key, "*.") {
			key = key[1:]
		}
		if key == "" {
			continue
		}
		rules := index.bySuffix[key]
		for _, rule := range resources[domain] {
			rule.Addresses = slices.Clone(rule.Addresses)
			for i := range rule.Addresses {
				rule.Addresses[i] = slices.Clone(rule.Addresses[i])
			}
			rules = append(rules, rule)
		}
		if len(rules) > len(resources[domain]) {
			sort.SliceStable(rules, func(i, j int) bool { return rules[i].Order < rules[j].Order })
		}
		index.bySuffix[key] = rules
		index.maxWidth = max(index.maxWidth, len(key))
	}
	return index
}

// Match returns rules from longest to shortest matching suffix. Keys with a
// leading dot are wildcard suffixes and keep their position before plain keys.
func (i DomainIndex) Match(host string) []DomainResource {
	var rules []DomainResource
	for pos := max(0, len(host)-i.maxWidth); pos < len(host); pos++ {
		if pos == 0 || host[pos] == '.' || host[pos-1] == '.' {
			rules = append(rules, i.bySuffix[host[pos:]]...)
		}
	}
	return rules
}

func NormalizeHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
