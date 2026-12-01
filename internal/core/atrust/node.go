// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/ping"
)

const pingNum = 3

type NodeGroup struct {
	WAN []string
	LAN []string
}

type nodeGroupsProbeFunc func(map[string][]string) map[string]string

func getBestNodes(ctx context.Context, nodeGroups map[string]NodeGroup, dialContext DialContextFunc, tlsConfig *tls.Config) map[string]string {
	return selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		return getBestReachableNodes(ctx, nodeGroups, dialContext, tlsConfig)
	})
}

func selectBestNodes(nodeGroups map[string]NodeGroup, probe nodeGroupsProbeFunc) map[string]string {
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

func getBestReachableNodes(ctx context.Context, nodeGroups map[string][]string, dialContext DialContextFunc, tlsConfig *tls.Config) map[string]string {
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
				if node, score := probeNodeGroup(ctx, group.nodes, dialContext, tlsConfig); node != "" {
					resultMu.Lock()
					bestNodes[group.group] = node
					resultMu.Unlock()
					log.Printf("Best node in group %s: %s with quality score %d ms", group.group, node, score.Milliseconds())
				}
			}
		})
	}
	workers.Wait()
	return bestNodes
}

func probeNodeGroup(ctx context.Context, nodes []string, dial DialContextFunc, tlsConfig *tls.Config) (string, time.Duration) {
	type nodeProbe struct {
		address string
		ping    *ping.TCPing
		done    <-chan struct{}
	}
	probes := make([]nodeProbe, 0, len(nodes))
	for _, address := range nodes {
		host, portText, err := net.SplitHostPort(address)
		port, portErr := strconv.ParseUint(portText, 10, 16)
		if err != nil || host == "" || portErr != nil || port == 0 {
			continue
		}
		probe := ping.NewTCPing()
		probe.SetDialContext(dial)
		probe.SetTLSConfig(tlsConfig)
		probe.SetTarget(&ping.Target{
			Protocol: ping.TCP,
			Host:     host,
			Port:     int(port),
			Counter:  pingNum,
			Interval: 500 * time.Millisecond,
			Timeout:  time.Second,
		})
		probes = append(probes, nodeProbe{address, probe, probe.StartWithContext(ctx)})
	}
	var bestNode string
	var bestScore time.Duration
	for _, probe := range probes {
		<-probe.done
		score, reachable := nodeProbeScore(probe.ping.Result())
		if reachable && (bestNode == "" || score < bestScore) {
			bestNode, bestScore = probe.address, score
		}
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

func nodeProbeScore(result *ping.Result) (time.Duration, bool) {
	if result == nil || result.SuccessCounter == 0 {
		return 0, false
	}
	penalty := time.Second
	if result.Target != nil && result.Target.Timeout > 0 {
		penalty = result.Target.Timeout
	}
	return result.Avg() + time.Duration(result.Failed())*penalty, true
}

func (c *Client) updateBestNodes(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		bestNodes := getBestNodes(ctx, c.NodeGroups, c.underlayDialer.DialContext, c.tunnelTLSConfig())
		c.BestNodesRWMutex.Lock()
		c.BestNodes = bestNodes
		c.BestNodesRWMutex.Unlock()

		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.evictStaleConns(bestNodes, c.MajorNodeGroup)
		}
	}
}
