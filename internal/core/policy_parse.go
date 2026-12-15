// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
	"github.com/Unique-Lab/hust-connect/internal/tun"
)

// policySnapshot is built before the connection is published. The router and
// TUN capture use the same policy for the attachment's lifetime. SID refreshes
// are independent of this generation.
type policySnapshot struct {
	generation uint64
	ip         IPIndex
	domain     DomainIndex
	dnsServers []string
}

type resourceRules struct {
	ipResources     IPIndex
	domainResources DomainResources
}

func compileSessionPolicy(clientResource *atrust.ClientResource) (policySnapshot, error) {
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

	outcomes := make(map[string]int)
	appIndex, order := 0, 0
	accepted, failed, filtered := 0, 0, 0
	for _, group := range appInfo {
		for _, app := range group.Apps {
			appIndex++
			if app.AccessModel != "L3VPN" {
				filtered += len(app.AddressList)
				outcomes["unsupported_access_model"] += len(app.AddressList)
				if trace {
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
				status := "filtered"
				switch reason {
				case "":
					accepted++
					outcomes[kind]++
					continue
				case "invalid_port", "invalid_port_range", "invalid_ip_range":
					failed++
					status = "failed"
				default:
					filtered++
				}
				outcomes[reason]++
				if !trace {
					continue
				}
				log.RouteDebugf("stage=policy_address generation=%d app_index=%d address_index=%d status=%s reason=%s target=%s",
					generation, appIndex, source.addressIndex, status, reason, log.RouteTag(address.Host))
			}
		}
	}

	if trace {
		status := "accepted"
		if accepted == 0 && failed > 0 {
			status = "failed"
		}
		log.RouteDebugf("stage=policy_parse generation=%d status=%s addresses_accepted=%d addresses_failed=%d addresses_filtered=%d ip_rules=%d domain_rules=%d dns_servers=%d node_groups=%d outcomes=%v",
			generation, status, accepted, failed, filtered, len(c.ipResources), outcomes["domain"]+outcomes["wildcard_domain"], len(clientResource.DNSServers), clientResource.NodeGroupCount, outcomes)
	}
	counts := fmt.Sprintf("accepted=%d filtered=%d failed=%d outcomes=%v", accepted, filtered, failed, outcomes)
	switch {
	case accepted == 0 && failed > 0:
		return policySnapshot{}, &atrust.SetupError{Stage: atrust.SetupResources, Err: fmt.Errorf("no usable VPN routes after policy parse failure (%s)", counts)}
	case failed > 0:
		log.Warnf("policy", "Partial VPN policy (%s). Unmatched traffic may connect directly.", counts)
	case accepted == 0:
		log.Warnf("policy", "No VPN routes (%s). Unmatched traffic may connect directly.", counts)
	default:
		log.Infof("policy", "VPN policy (%s)", counts)
	}
	return policySnapshot{
		generation: clientResource.Generation,
		ip:         buildIPIndex(c.ipResources),
		domain:     newDomainIndex(c.domainResources),
		dnsServers: slices.Clone(clientResource.DNSServers),
	}, nil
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
	baseID := ruleID{app: uint32(source.appIndex), address: uint32(source.addressIndex)}
	rule := policyRule{
		TraceID: baseID, PortMin: uint16(portMin), PortMax: uint16(portMax),
		Protocol: address.Protocol, AppID: app.ID, NodeGroupID: app.NodeGroupID, EnableTCPPrefL3: app.EnableTCPPrefL3,
	}
	if kind != "domain" {
		c.ipResources = append(c.ipResources, indexedResource{policyRule: rule, start: ipMin, end: ipMax})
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
	domainRule := &DomainResource{policyRule: rule, Order: source.order, AddrPretend: resourceAddrPretend(app.AddrPretend)}
	ipv4, invalid := 0, 0
	for index, text := range address.IP {
		ip := resourceIP(text)
		if !ip.IsValid() {
			invalid++
			continue
		}
		domainRule.Addresses = append(domainRule.Addresses, ip)
		if ip.Is4() {
			ipv4++
			rule.TraceID.ip = uint32(index + 1)
			v := binary.BigEndian.Uint32(ip.AsSlice())
			c.ipResources = append(c.ipResources, indexedResource{policyRule: rule, start: v, end: v})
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

func resourceIP(text string) netip.Addr {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}
	}
	return ip.Unmap()
}

func classifyResourceHost(host string) (start, end uint32, kind, reason string) {
	// IPv4 literals, prefixes and ranges start with a digit. IPv6 has a
	// colon. Skip unsuccessful IP parses for ordinary domain rules.
	if host != "" && (host[0] < '0' || host[0] > '9') && !strings.Contains(host, ":") {
		return 0, 0, "domain", ""
	}
	if ip := resourceIP(host); ip.IsValid() {
		if !ip.Is4() {
			return 0, 0, "", "unsupported_ipv6"
		}
		v := binary.BigEndian.Uint32(ip.AsSlice())
		return v, v, "ipv4", ""
	}
	if prefix, err := netip.ParsePrefix(host); err == nil {
		ip := prefix.Masked().Addr().Unmap()
		if !ip.Is4() {
			return 0, 0, "", "unsupported_ipv6_cidr"
		}
		// Count host bits before unmapping so both IPv4 /24 and mapped /120 cover 256 addresses.
		hostBits := prefix.Addr().BitLen() - prefix.Bits()
		start = binary.BigEndian.Uint32(ip.AsSlice())
		return start, start | (uint32(1)<<hostBits - 1), "ipv4_cidr", ""
	}
	if left, right, ok := strings.Cut(host, "-"); ok {
		lo, hi := resourceIP(left), resourceIP(right)
		if lo.IsValid() && hi.IsValid() {
			if !lo.Is4() || !hi.Is4() {
				return 0, 0, "", "unsupported_ipv6_range"
			}
			start, end = binary.BigEndian.Uint32(lo.AsSlice()), binary.BigEndian.Uint32(hi.AsSlice())
			if start > end {
				return 0, 0, "", "invalid_ip_range"
			}
			return start, end, "ipv4_range", ""
		}
	}
	return 0, 0, "domain", ""
}

func normalizePolicyDomain(domain string) string {
	domain = tun.NormalizeHostname(domain)
	if strings.HasPrefix(domain, "*.") {
		domain = domain[1:]
	}
	if strings.Contains(domain, "*") {
		return ""
	}
	return domain
}

func matchL3IPResource(index IPIndex, destination netip.Addr, protocol string, port int) (atrust.L3Route, bool) {
	resource, ok := index.match(destination, selector{network: protocol, port: port, l3Only: true})
	return atrust.L3Route{AppID: resource.AppID, NodeGroupID: resource.NodeGroupID}, ok
}
