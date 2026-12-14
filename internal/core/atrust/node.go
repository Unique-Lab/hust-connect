// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

const (
	nodeProbeAttempts = 3
	nodeProbeTimeout  = time.Second
)

type NodeGroup struct {
	WAN []string
	LAN []string
}

// NodeProbeError summarizes unusable endpoints without exposing addresses or raw errors.
type NodeProbeError struct {
	dns, tcp, tls                                int
	certName, certTrust, certValidity, certOther int
}

func (e *NodeProbeError) Error() string {
	cert := e.certName + e.certTrust + e.certValidity + e.certOther
	if e.dns+e.tcp+e.tls+cert == 0 {
		return "The gateway did not provide a usable tunnel node address."
	}
	summary := fmt.Sprintf("No VPN tunnel node passed the probe (DNS: %d, TCP: %d, TLS: %d, certificate: %d).", e.dns, e.tcp, e.tls, cert)
	if cert > 0 {
		summary += fmt.Sprintf(" Certificate failures (name mismatch: %d, untrusted issuer: %d, expired or not yet valid: %d, other: %d).", e.certName, e.certTrust, e.certValidity, e.certOther)
	}
	return summary
}

func (e *NodeProbeError) record(err error) {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var name x509.HostnameError
	var trust x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var handshake *tlsHandshakeError
	switch {
	case err == nil:
	case errors.As(err, &name):
		e.certName++
	case errors.As(err, &trust):
		e.certTrust++
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		e.certValidity++
	case errors.As(err, &cert):
		e.certOther++
	case errors.As(err, &handshake):
		e.tls++
	case errors.As(err, &dns):
		e.dns++
	default:
		e.tcp++
	}
}

func (c *Control) probeNodes(ctx context.Context, catalog nodeCatalog, config *tls.Config, incumbent map[string]string) (map[string]string, *NodeProbeError) {
	return selectBestNodes(ctx, catalog.groups, incumbent, func(addr string, firstSuccess bool) nodeProbeResult {
		return probeNode(ctx, addr, c.underlayDialer, config, firstSuccess)
	})
}

// Limit concurrent groups while probing the addresses in each class together.
// Each group can fall back to LAN as soon as its own WAN probes finish.
func selectBestNodes(ctx context.Context, groups map[string]NodeGroup, incumbent map[string]string, probe func(string, bool) nodeProbeResult) (map[string]string, *NodeProbeError) {
	queue := make(chan string, len(groups))
	for id := range groups {
		queue <- id
	}
	close(queue)

	var workers sync.WaitGroup
	var mu sync.Mutex
	var failures NodeProbeError
	best := make(map[string]string)
	for range min(4, len(groups)) {
		workers.Go(func() {
			for id := range queue {
				group := groups[id]
				for _, addresses := range [][]string{group.WAN, group.LAN} {
					if ctx.Err() != nil {
						return
					}
					if len(addresses) == 0 {
						continue
					}
					// The catalog contains only normalized host:port pairs.
					// On startup a lone candidate needs no comparative score.
					firstSuccess := incumbent == nil && len(addresses) == 1
					results := make([]nodeProbeResult, len(addresses))
					var probes sync.WaitGroup
					for i, addr := range addresses {
						probes.Go(func() { results[i] = probe(addr, firstSuccess) })
					}
					probes.Wait()
					mu.Lock()
					node, score := pickProbedNode(addresses, results, incumbent[id], &failures)
					if node != "" {
						best[id] = node
					}
					mu.Unlock()
					if node != "" {
						log.Infof("node", "Best node in group %s: %s with quality score %d ms", id, node, score.Milliseconds())
						break
					}
				}
			}
		})
	}
	workers.Wait()
	return best, &failures
}

func pickProbedNode(nodes []string, results []nodeProbeResult, incumbent string, failures *NodeProbeError) (string, time.Duration) {
	var bestNode string
	var bestScore, incumbentScore time.Duration
	var incumbentReachable bool
	for i, result := range results {
		score, reachable := nodeProbeScore(result)
		if !reachable {
			failures.record(result.LastError)
			continue
		}
		if incumbent == nodes[i] {
			incumbentScore, incumbentReachable = score, true
		}
		if bestNode == "" || score < bestScore {
			bestNode, bestScore = nodes[i], score
		}
	}
	// Within the selected WAN or LAN class, switch only for a meaningful gain.
	// This avoids a full tunnel handshake on ordinary probe jitter.
	if incumbentReachable && incumbentScore-bestScore < max(20*time.Millisecond, incumbentScore/5) {
		return incumbent, incumbentScore
	}
	return bestNode, bestScore
}

func normalizeNodeAddress(address string) (string, bool) {
	address = strings.TrimSpace(address)
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host, port = address, "441"
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	} else if host == "" || strings.ContainsAny(host, ":/[]?#@\\ \t\r\n") {
		return "", false
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.FormatUint(portNumber, 10)), true
}

func nodeProbeScore(result nodeProbeResult) (time.Duration, bool) {
	if result.SuccessCounter == 0 {
		return 0, false
	}
	mean := result.TotalDuration / time.Duration(result.SuccessCounter)
	return mean + time.Duration(result.Counter-result.SuccessCounter)*nodeProbeTimeout, true
}

type nodeSnapshot struct {
	major     string
	addresses map[string]string
}

func (n nodeSnapshot) nodeForGroup(group string) string {
	if addr := n.addresses[group]; addr != "" {
		return addr
	}
	return n.addresses[n.major]
}

func (c *Control) publishNodes(nodes nodeSnapshot) {
	nodes.addresses = maps.Clone(nodes.addresses)
	c.publicationMu.Lock()
	next := c.snapshot()
	next.nodes = nodes
	c.current.Store(&next)
	c.publicationMu.Unlock()
	select {
	case c.nodesChanged <- struct{}{}:
	default:
	}
}

func (c *Control) startNodeRefresh(catalog nodeCatalog, config *tls.Config, interval time.Duration) {
	c.workers.Go(func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-c.Context().Done():
				return
			case <-ticker.C:
			}
			previous := c.snapshot().nodes
			nodes, _ := c.probeNodes(c.Context(), catalog, config, previous.addresses)
			if c.Context().Err() != nil {
				return
			}
			now := time.Now()
			c.lastNodeRefresh.Store(&now)
			next := retainNodeSelections(catalog, previous, nodes)
			if next.major != previous.major || !maps.Equal(next.addresses, previous.addresses) {
				c.publishNodes(next)
			}
		}
	})
}

// A probe round can fail transiently. Keep each last-known address as long as
// it is still present in the gateway's catalog; never retain removed nodes.
func retainNodeSelections(catalog nodeCatalog, previous nodeSnapshot, probed map[string]string) nodeSnapshot {
	next := make(map[string]string, len(catalog.groups))
	for id, group := range catalog.groups {
		if addr := probed[id]; addr != "" {
			next[id] = addr
		} else if addr := previous.addresses[id]; addr != "" && (slices.Contains(group.WAN, addr) || slices.Contains(group.LAN, addr)) {
			next[id] = addr
		}
	}
	return nodeSnapshot{major: catalog.major, addresses: next}
}

// LastNodeRefresh records a completed periodic probe, including unchanged selections.
func (c *Control) LastNodeRefresh() time.Time {
	if t := c.lastNodeRefresh.Load(); t != nil {
		return *t
	}
	return time.Time{}
}
