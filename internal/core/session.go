// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"slices"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
)

// policySnapshot is built before the connection is published. The router and
// TUN capture use the same policy for the attachment's lifetime. SID refreshes
// are independent of this generation.
type policySnapshot struct {
	generation uint64
	ip         *IPIndex
	domain     DomainIndex
	domains    []string
	dnsServers []string
}

func newPolicySnapshot(generation uint64, index *IPIndex, resources DomainResources) policySnapshot {
	domains := slices.Clone(campusDNSSuffixes)
	for domain := range resources {
		domain = strings.TrimPrefix(strings.TrimPrefix(NormalizeHostname(domain), "*."), ".")
		if domain != "" {
			domains = append(domains, domain)
		}
	}
	slices.Sort(domains)
	return policySnapshot{
		generation: generation,
		ip:         index,
		domain:     NewDomainIndex(resources),
		domains:    slices.Compact(domains),
	}
}

// compileSessionPolicy publishes a single policy for new flows and TUN capture.
// Refreshing a gateway ticket does not replace the attachment's resource policy.
func compileSessionPolicy(resources *atrust.ClientResource) policySnapshot {
	index, domains := parsePolicyResource(resources)
	snapshot := newPolicySnapshot(resources.Generation, index, domains)
	snapshot.dnsServers = slices.Clone(resources.DNSServers)
	return snapshot
}
