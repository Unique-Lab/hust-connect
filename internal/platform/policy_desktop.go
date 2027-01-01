// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build (linux && !android) || windows

package platform

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

const deviceMTU = 1400
const maxConfigSize = 4 << 20
const maxLinkDNSDomains = 1024

var (
	linkPrefix   = netip.MustParsePrefix("198.19.255.253/30")
	dnsAddr      = netip.MustParseAddr("198.19.255.254")
	domainPrefix = netip.MustParsePrefix("198.19.224.0/20")
	domainLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type tunnelConfig struct {
	Prefixes []netip.Prefix
	Domains  []string
}

func (cfg tunnelConfig) validate() error {
	if len(cfg.Domains) == 0 || len(cfg.Domains) > maxLinkDNSDomains {
		return fmt.Errorf("cannot configure %d split DNS domains on a single TUN link (limit %d)", len(cfg.Domains), maxLinkDNSDomains)
	}
	for _, prefix := range cfg.Prefixes {
		if !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix != prefix.Masked() ||
			prefix.Overlaps(linkPrefix.Masked()) || prefix.Overlaps(domainPrefix) {
			return errors.New("unsupported or conflicting TUN route")
		}
	}
	for _, domain := range cfg.Domains {
		if len(domain) > 253 || !strings.Contains(domain, ".") {
			return errors.New("invalid split DNS domain")
		}
		for label := range strings.SplitSeq(domain, ".") {
			if !domainLabel.MatchString(label) {
				return errors.New("invalid split DNS domain")
			}
		}
	}
	return nil
}

func (cfg tunnelConfig) encode() ([]byte, error) {
	payload, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if len(payload) > maxConfigSize {
		return nil, fmt.Errorf("TUN configuration for %d IPv4 routes and %d DNS domains exceeds %d bytes",
			len(cfg.Prefixes), len(cfg.Domains), maxConfigSize)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...), nil
}

func readConfig(reader io.Reader) (tunnelConfig, error) {
	var cfg tunnelConfig
	var size [4]byte
	if _, err := io.ReadFull(reader, size[:]); err != nil {
		return cfg, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxConfigSize {
		return cfg, fmt.Errorf("invalid TUN configuration size %d bytes", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(payload, &cfg); err != nil {
		return cfg, err
	}
	return cfg, cfg.validate()
}

func splitDNSSuffixes(domains []string) []string {
	present := make(map[string]bool, len(domains))
	for _, domain := range domains {
		present[domain] = true
	}
	var suffixes []string
	for domain := range present {
		parent := domain
		for {
			_, rest, ok := strings.Cut(parent, ".")
			if !ok {
				suffixes = append(suffixes, domain)
				break
			}
			if present[rest] {
				break
			}
			parent = rest
		}
	}
	slices.Sort(suffixes)
	return suffixes
}
