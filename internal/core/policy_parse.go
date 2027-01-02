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

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"github.com/Unique-Lab/hust-connect/internal/log"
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
	c := resourceRules{domainResources: make(DomainResources)}
	outcomes := make(map[string]int)
	accepted, failed, filtered := 0, 0, 0
	l3PrefTCP, udpNonDNS := 0, 0
	for _, group := range clientResource.Data.AppList.Data.AppInfo {
		for _, app := range group.Apps {
			if app.AccessModel != "L3VPN" {
				filtered += len(app.AddressList)
				outcomes["unsupported_access_model"] += len(app.AddressList)
				continue
			}
			for _, address := range app.AddressList {
				kind, reason := c.parseResourceAddress(app, address)
				if reason == "" {
					accepted++
					outcomes[kind]++
					if app.EnableTCPPrefL3 && (address.Protocol == "tcp" || address.Protocol == "all") {
						l3PrefTCP++
					}
					if address.Protocol == "udp" && address.Port != "53" {
						udpNonDNS++
					}
					continue
				}
				switch reason {
				case "invalid_port", "invalid_port_range", "invalid_ip_range":
					failed++
				default:
					filtered++
				}
				outcomes[reason]++
			}
		}
	}

	counts := fmt.Sprintf("accepted=%d filtered=%d failed=%d l3_pref_tcp=%d udp_non_dns=%d outcomes=%v",
		accepted, filtered, failed, l3PrefTCP, udpNonDNS, outcomes)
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
	if l3PrefTCP > 0 || udpNonDNS > 0 {
		log.Warnf("policy", "Unsupported transport rules present (l3_pref_tcp=%d udp_non_dns=%d): only TCP tunnel and DNS UDP are supported; matching L3-only or non-DNS UDP traffic will fail instead of connecting directly.", l3PrefTCP, udpNonDNS)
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

func (c *resourceRules) parseResourceAddress(app atrust.ResourceApp, address atrust.ResourceAddress) (kind, reason string) {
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
	rule := policyRule{
		PortMin: uint16(portMin), PortMax: uint16(portMax),
		Protocol: address.Protocol, AppID: app.ID, NodeGroupID: app.NodeGroupID, EnableTCPPrefL3: app.EnableTCPPrefL3,
	}
	if kind != "domain" {
		c.ipResources = append(c.ipResources, indexedResource{policyRule: rule, start: ipMin, end: ipMax})
		return kind, ""
	}

	domain := normalizePolicyDomain(address.Host)
	if domain == "" {
		return "", "unsupported_domain"
	}
	if strings.HasPrefix(domain, ".") {
		kind = "wildcard_domain"
	}
	domainRule := &DomainResource{policyRule: rule, AddrPretend: resourceAddrPretend(app.AddrPretend)}
	for _, text := range address.IP {
		ip := resourceIP(text)
		if !ip.IsValid() {
			continue
		}
		domainRule.Addresses = append(domainRule.Addresses, ip)
		if ip.Is4() {
			v := binary.BigEndian.Uint32(ip.AsSlice())
			c.ipResources = append(c.ipResources, indexedResource{policyRule: rule, start: v, end: v})
		}
	}
	c.domainResources[domain] = append(c.domainResources[domain], domainRule)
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
	domain = dnsutil.NormalizeHostname(domain)
	if strings.HasPrefix(domain, "*.") {
		domain = domain[1:]
	}
	if strings.Contains(domain, "*") {
		return ""
	}
	return domain
}
