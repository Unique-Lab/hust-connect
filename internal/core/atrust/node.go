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
	"strconv"
	"strings"
	"sync"
	"time"

	"log"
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

func getBestNodes(ctx context.Context, nodeGroups map[string]NodeGroup, dialContext UnderlayDialer, tlsConfig *tls.Config) (map[string]string, *NodeProbeError) {
	var failures NodeProbeError
	nodes := selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		return getBestReachableNodes(ctx, nodeGroups, dialContext, tlsConfig, &failures)
	})
	return nodes, &failures
}

func selectBestNodes(nodeGroups map[string]NodeGroup, probe func(map[string][]string) map[string]string) map[string]string {
	wanNodeGroups := make(map[string][]string, len(nodeGroups))
	for group, nodes := range nodeGroups {
		wanNodeGroups[group] = nodes.WAN
	}
	bestNodes := probe(wanNodeGroups)

	fallbackNodeGroups := make(map[string][]string)
	for group, nodes := range nodeGroups {
		if bestNodes[group] == "" && len(nodes.LAN) > 0 {
			fallbackNodeGroups[group] = nodes.LAN
		}
	}

	if len(fallbackNodeGroups) == 0 {
		return bestNodes
	}
	for group, node := range probe(fallbackNodeGroups) {
		bestNodes[group] = node
	}
	return bestNodes
}

func getBestReachableNodes(ctx context.Context, nodeGroups map[string][]string, dialContext UnderlayDialer, tlsConfig *tls.Config, failures *NodeProbeError) map[string]string {
	type groupProbe struct {
		group string
		nodes []string
	}
	groups := make(chan groupProbe, len(nodeGroups))
	for group, nodes := range nodeGroups {
		if len(nodes) > 0 {
			groups <- groupProbe{group, nodes}
		}
	}
	close(groups)

	var workers sync.WaitGroup
	var resultMu sync.Mutex
	bestNodes := make(map[string]string)
	for range min(4, len(groups)) {
		workers.Go(func() {
			for group := range groups {
				if ctx.Err() != nil {
					return
				}
				node, score, failed := probeNodeGroup(ctx, group.nodes, dialContext, tlsConfig)
				resultMu.Lock()
				failures.dns += failed.dns
				failures.tcp += failed.tcp
				failures.tls += failed.tls
				failures.certName += failed.certName
				failures.certTrust += failed.certTrust
				failures.certValidity += failed.certValidity
				failures.certOther += failed.certOther
				if node != "" {
					bestNodes[group.group] = node
				}
				resultMu.Unlock()
				if node != "" {
					log.Printf("Best node in group %s: %s with quality score %d ms", group.group, node, score.Milliseconds())
				}
			}
		})
	}
	workers.Wait()
	return bestNodes
}

func probeNodeGroup(ctx context.Context, nodes []string, dial UnderlayDialer, tlsConfig *tls.Config) (string, time.Duration, NodeProbeError) {
	results := make([]nodeProbeResult, len(nodes))
	var workers sync.WaitGroup
	for i, address := range nodes {
		host, portText, err := net.SplitHostPort(address)
		port, portErr := strconv.ParseUint(portText, 10, 16)
		if err != nil || host == "" || portErr != nil || port == 0 {
			continue
		}
		workers.Go(func() {
			results[i] = probeNode(ctx, address, dial, tlsConfig)
		})
	}
	workers.Wait()
	var bestNode string
	var bestScore time.Duration
	var failures NodeProbeError
	for i, result := range results {
		score, reachable := nodeProbeScore(result)
		if !reachable {
			failures.record(result.LastError)
		}
		if reachable && (bestNode == "" || score < bestScore) {
			bestNode, bestScore = nodes[i], score
		}
	}
	return bestNode, bestScore, failures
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
	c.snapshotMu.Lock()
	c.current.nodes = nodes
	c.snapshotMu.Unlock()
	select {
	case c.nodesChanged <- struct{}{}:
	default:
	}
}

func (c *Control) startNodeRefresh(catalog nodeCatalog, config *tls.Config, interval time.Duration) {
	c.nodesDone = make(chan struct{})
	go func() {
		defer close(c.nodesDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-c.Context().Done():
				return
			case <-ticker.C:
			}
			nodes, _ := getBestNodes(c.Context(), catalog.groups, c.underlayDialer, config)
			if c.Context().Err() != nil {
				return
			}
			c.publishNodes(nodeSnapshot{major: catalog.major, addresses: nodes})
		}
	}()
}
