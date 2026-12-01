// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"errors"
	"net"
)

var ErrResourceNotFound = errors.New("resource not found")

type IPResource struct {
	IPMin           net.IP
	IPMax           net.IP
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
}

type DomainResource struct {
	PortMin         int
	PortMax         int
	Protocol        string
	AppID           string
	NodeGroupID     string
	EnableTCPPrefL3 bool
	AddrPretend     bool
	Order           int
	Addresses       []net.IP
}

// Route identifies the gateway application chosen for a single dial.
type Route struct {
	AppID, NodeGroupID, Host     string
	EnableTCPPrefL3, AddrPretend bool
}

func (r IPResource) Route() Route {
	return Route{AppID: r.AppID, NodeGroupID: r.NodeGroupID, EnableTCPPrefL3: r.EnableTCPPrefL3}
}

func (r DomainResource) Route(host string) Route {
	return Route{AppID: r.AppID, NodeGroupID: r.NodeGroupID, EnableTCPPrefL3: r.EnableTCPPrefL3,
		Host: host, AddrPretend: r.AddrPretend}
}

type DomainResources map[string][]DomainResource

func MatchDomainTunnel(resources []DomainResource, network string, port int) (DomainResource, bool) {
	if network == "tcp" {
		if resource, ok := MatchDomainResourceWhere(resources, network, port, func(r DomainResource) bool { return !r.EnableTCPPrefL3 }); ok {
			return resource, true
		}
	}
	return MatchDomainResource(resources, network, port)
}

func MatchDomainResource(resources []DomainResource, network string, port int) (DomainResource, bool) {
	return MatchDomainResourceWhere(resources, network, port, nil)
}

func MatchDomainResourceWhere(resources []DomainResource, network string, port int, accept func(DomainResource) bool) (DomainResource, bool) {
	for _, resource := range resources {
		protocolMatches := resource.Protocol == network || resource.Protocol == "all"
		portMatches := network == "icmp" || resource.PortMin <= port && port <= resource.PortMax
		if protocolMatches && portMatches && (accept == nil || accept(resource)) {
			return resource, true
		}
	}
	return DomainResource{}, false
}
