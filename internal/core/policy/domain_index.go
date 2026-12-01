// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"sort"
	"strings"
)

type domainResourceEntry struct {
	domain    string
	resources []DomainResource
}

type domainResourceNode struct {
	children map[byte]*domainResourceNode
	entry    *domainResourceEntry
}

type DomainIndex struct {
	root *domainResourceNode
}

func NewDomainIndex(resources DomainResources) *DomainIndex {
	index := &DomainIndex{root: &domainResourceNode{}}
	for domain, domainResources := range resources {
		normalized := NormalizeHostname(domain)
		if strings.HasPrefix(normalized, "*.") {
			normalized = normalized[1:]
		}
		if normalized == "" {
			continue
		}
		node := index.root
		for pos := len(normalized) - 1; pos >= 0; pos-- {
			if node.children == nil {
				node.children = make(map[byte]*domainResourceNode)
			}
			child := node.children[normalized[pos]]
			if child == nil {
				child = &domainResourceNode{}
				node.children[normalized[pos]] = child
			}
			node = child
		}
		if node.entry == nil {
			node.entry = &domainResourceEntry{domain: domain}
		}
		node.entry.resources = append(node.entry.resources, domainResources...)
		// Preserve gateway order if callers provide aliases of a canonical key.
		if len(node.entry.resources) > len(domainResources) {
			sort.SliceStable(node.entry.resources, func(i, j int) bool { return node.entry.resources[i].Order < node.entry.resources[j].Order })
		}
	}
	return index
}

// Match looks up rules for a normalized hostname.
func (i *DomainIndex) Match(host string) (string, []DomainResource, bool) {
	if i == nil || i.root == nil {
		return "", nil, false
	}
	node := i.root
	var matches []*domainResourceEntry
	for pos := len(host) - 1; pos >= 0; pos-- {
		node = node.children[host[pos]]
		if node == nil {
			break
		}
		boundary := pos == 0 || host[pos] == '.' || host[pos-1] == '.'
		if node.entry != nil && boundary {
			matches = append(matches, node.entry)
		}
	}
	if len(matches) == 0 {
		return "", nil, false
	}
	mostSpecific := matches[len(matches)-1]
	resources := make([]DomainResource, 0)
	for pos := len(matches) - 1; pos >= 0; pos-- {
		resources = append(resources, matches[pos].resources...)
	}
	return mostSpecific.domain, resources, true
}

func NormalizeHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
