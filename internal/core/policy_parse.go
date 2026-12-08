// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type resourceRules struct {
	ipResources     []IPResource
	domainResources DomainResources
}

func parsePolicyResource(clientResource *atrust.ClientResource) (*IPIndex, DomainResources) {
	generation := clientResource.Generation
	trace := log.RouteDebugEnabled()
	c := resourceRules{domainResources: make(DomainResources)}
	appInfo := clientResource.Data.AppList.Data.AppInfo
	if trace {
		apps, addresses := 0, 0
		for _, group := range appInfo {
			apps += len(group.Apps)
			for _, app := range group.Apps {
				addresses += len(app.AddressList)
			}
		}
		log.RouteDebugf("stage=policy_received generation=%d raw_apps=%d raw_addresses=%d", generation, apps, addresses)
	}

	var outcomes map[string]int
	if trace {
		outcomes = make(map[string]int)
	}
	appIndex, order := 0, 0
	accepted, failed, filtered := 0, 0, 0
	domainRules := 0
	for _, group := range appInfo {
		for _, app := range group.Apps {
			appIndex++
			if app.AccessModel != "L3VPN" {
				if trace {
					filtered += len(app.AddressList)
					outcomes["unsupported_access_model"] += len(app.AddressList)
					log.RouteDebugf("stage=policy_app generation=%d app_index=%d app=%s status=filtered reason=unsupported_access_model addresses=%d",
						generation, appIndex, log.RouteTag(app.ID), len(app.AddressList))
				}
				continue
			}
			if trace {
				_, hasAddrPretend := app.AddrPretend.(bool)
				log.RouteDebugf("stage=policy_app generation=%d app_index=%d app=%s node_group=%s status=accepted addresses=%d tcp_pref_l3=%t addr_pretend=%t addr_pretend_defaulted=%t",
					generation, appIndex, log.RouteTag(app.ID), log.RouteTag(app.NodeGroupID), len(app.AddressList),
					app.EnableTCPPrefL3, resourceAddrPretend(app.AddrPretend), !hasAddrPretend)
			}
			for addressIndex, address := range app.AddressList {
				order++
				source := resourceSource{generation: generation, appIndex: appIndex, addressIndex: addressIndex + 1, order: order}
				kind, reason := c.parseResourceAddress(app, address, source, trace)
				if !trace {
					continue
				}
				status := "filtered"
				switch reason {
				case "":
					accepted++
					outcomes[kind]++
					if kind == "domain" || kind == "wildcard_domain" {
						domainRules++
					}
					continue
				case "invalid_port", "invalid_port_range", "invalid_ip_range":
					failed++
					status = "failed"
				default:
					filtered++
				}
				outcomes[reason]++
				log.RouteDebugf("stage=policy_address generation=%d app_index=%d address_index=%d status=%s reason=%s target=%s",
					generation, appIndex, source.addressIndex, status, reason, log.RouteTag(address.Host))
			}
		}
	}

	if trace {
		log.RouteDebugf("stage=policy_parse generation=%d status=accepted addresses_accepted=%d addresses_failed=%d addresses_filtered=%d ip_rules=%d domain_rules=%d dns_servers=%d node_groups=%d outcomes=%v",
			generation, accepted, failed, filtered, len(c.ipResources), domainRules, len(clientResource.DNSServers), clientResource.NodeGroupCount, outcomes)
	}
	return NewIPIndex(c.ipResources), c.domainResources
}

func resourceAddrPretend(value any) bool {
	if value, ok := value.(bool); ok {
		return value
	}
	return true
}

type resourceSource struct {
	generation             uint64
	appIndex, addressIndex int
	order                  int
}

func (s resourceSource) id() string {
	return fmt.Sprintf("g%d-a%d-r%d", s.generation, s.appIndex, s.addressIndex)
}

func (c *resourceRules) parseResourceAddress(app atrust.ResourceApp, address atrust.ResourceAddress, source resourceSource, trace bool) (kind, reason string) {
	switch address.Protocol {
	case "tcp", "udp", "all":
	default:
		return "", "unsupported_protocol"
	}
	minText, maxText, ranged := strings.Cut(address.Port, "-")
	portMin, err := strconv.Atoi(minText)
	if ranged && (err != nil || strings.Contains(maxText, "-")) {
		return "", "invalid_port_range"
	}
	portMax := portMin
	if err != nil {
		return "", "invalid_port"
	}
	if ranged {
		portMax, err = strconv.Atoi(maxText)
		if err != nil {
			return "", "invalid_port_range"
		}
	}
	if portMin < 0 || portMax > 65535 || portMax < portMin {
		return "", "invalid_port_range"
	}

	ipMin, ipMax, kind, reason := classifyResourceHost(address.Host)
	if reason != "" {
		return "", reason
	}
	rule := IPResource{
		TraceID: source.id(), IPMin: ipMin, IPMax: ipMax, PortMin: portMin, PortMax: portMax,
		Protocol: address.Protocol, AppID: app.ID, NodeGroupID: app.NodeGroupID, EnableTCPPrefL3: app.EnableTCPPrefL3,
	}
	if ipMin != nil {
		c.ipResources = append(c.ipResources, rule)
		if trace {
			log.RouteDebugf("stage=policy_rule generation=%d resource=%s kind=%s target=%s protocol=%s port_min=%d port_max=%d",
				source.generation, rule.TraceID, kind, log.RouteTag(address.Host), rule.Protocol, rule.PortMin, rule.PortMax)
		}
		return kind, ""
	}

	domain := normalizePolicyDomain(address.Host)
	if domain == "" {
		return "", "unsupported_domain"
	}
	if strings.HasPrefix(domain, ".") {
		kind = "wildcard_domain"
	}
	domainRule := DomainResource{
		TraceID: rule.TraceID, Order: source.order, PortMin: portMin, PortMax: portMax, Protocol: address.Protocol,
		AppID: app.ID, NodeGroupID: app.NodeGroupID, EnableTCPPrefL3: app.EnableTCPPrefL3, AddrPretend: resourceAddrPretend(app.AddrPretend),
	}
	ipv4, invalid := 0, 0
	for index, text := range address.IP {
		ip := net.ParseIP(text)
		if ip == nil {
			invalid++
			continue
		}
		domainRule.Addresses = append(domainRule.Addresses, ip)
		if ip := ip.To4(); ip != nil {
			ipv4++
			rule.TraceID = fmt.Sprintf("%s-ip%d", domainRule.TraceID, index+1)
			rule.IPMin, rule.IPMax = ip, ip
			c.ipResources = append(c.ipResources, rule)
			if trace {
				log.RouteDebugf("stage=policy_rule generation=%d resource=%s source=%s kind=domain_ipv4 target=%s protocol=%s port_min=%d port_max=%d",
					source.generation, rule.TraceID, domainRule.TraceID, log.RouteTag(ip.String()), rule.Protocol, rule.PortMin, rule.PortMax)
			}
		}
	}
	c.domainResources[domain] = append(c.domainResources[domain], domainRule)
	if trace {
		log.RouteDebugf("stage=policy_rule generation=%d resource=%s kind=%s target=%s raw_target=%s protocol=%s port_min=%d port_max=%d ipv4=%d ipv6=%d invalid_resolved_ip=%d",
			source.generation, domainRule.TraceID, kind, log.RouteTag(domain), log.RouteTag(address.Host), rule.Protocol, rule.PortMin, rule.PortMax,
			ipv4, len(domainRule.Addresses)-ipv4, invalid)
	}
	return kind, ""
}

func classifyResourceHost(host string) (ipMin, ipMax net.IP, kind, reason string) {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() == nil {
			return nil, nil, "", "unsupported_ipv6"
		}
		return ip, ip, "ipv4", ""
	}
	if _, ipNet, err := net.ParseCIDR(host); err == nil {
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			return nil, nil, "", "unsupported_ipv6_cidr"
		}
		ipMax4 := make(net.IP, len(ip4))
		for i := range ip4 {
			ipMax4[i] = ip4[i] | ^ipNet.Mask[i]
		}
		return ip4.To16(), ipMax4.To16(), "ipv4_cidr", ""
	}
	if parts := strings.Split(host, "-"); len(parts) == 2 {
		ipMin, ipMax := net.ParseIP(parts[0]), net.ParseIP(parts[1])
		if ipMin != nil && ipMax != nil {
			if ipMin.To4() == nil || ipMax.To4() == nil {
				return nil, nil, "", "unsupported_ipv6_range"
			}
			if bytes.Compare(ipMin.To4(), ipMax.To4()) > 0 {
				return nil, nil, "", "invalid_ip_range"
			}
			return ipMin, ipMax, "ipv4_range", ""
		}
	}
	return nil, nil, "domain", ""
}

func normalizePolicyDomain(domain string) string {
	domain = NormalizeHostname(domain)
	if strings.HasPrefix(domain, "*.") {
		domain = domain[1:]
	}
	if strings.Contains(domain, "*") {
		return ""
	}
	return domain
}

func matchL3IPResource(index *IPIndex, destination net.IP, protocol string, port int) (atrust.L3Route, bool) {
	resource, ok := index.match(destination, ipMatch{network: protocol, port: port, l3Only: true})
	return atrust.L3Route{AppID: resource.AppID, NodeGroupID: resource.NodeGroupID}, ok
}
