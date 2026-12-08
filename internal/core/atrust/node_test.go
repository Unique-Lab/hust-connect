// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNodeProbeErrorOmitsRawErrors(t *testing.T) {
	var failures NodeProbeError
	sensitive := errors.New("private fixture endpoint")
	failures.record(&net.DNSError{Name: sensitive.Error()})
	failures.record(sensitive)
	failures.record(&tlsHandshakeError{error: sensitive})
	failures.record(&tlsHandshakeError{error: &tls.CertificateVerificationError{Err: sensitive}})
	failures.record(&tlsHandshakeError{error: &tls.CertificateVerificationError{Err: x509.HostnameError{Host: sensitive.Error()}}})
	failures.record(&tlsHandshakeError{error: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}})
	failures.record(&tlsHandshakeError{error: &tls.CertificateVerificationError{Err: x509.CertificateInvalidError{Reason: x509.Expired}}})
	if got := failures.Error(); !strings.Contains(got, "DNS: 1, TCP: 1, TLS: 1, certificate: 4") ||
		!strings.Contains(got, "name mismatch: 1, untrusted issuer: 1, expired or not yet valid: 1, other: 1") || strings.Contains(got, sensitive.Error()) {
		t.Fatalf("unexpected failure summary: %s", got)
	}
}

func TestParseResourceSeparatesWANAndLANNodes(t *testing.T) {
	resource := []byte(`{
		"data": {
			"appList": {
				"data": {
					"config": {
						"nodeGroupConf": {
							"majorNodeGroup": {"id": "group"},
							"nodeGroupList": [{
								"id": "group",
								"addressInfo": [
									{"address": "bad.example.com:bogus", "type": "wan"},
									{"address": "wan.example.com:441", "type": "wan"},
									{"address": "2001:db8::1", "type": "wan"},
									{"address": "[2001:db8::2]:443", "type": "lan"},
									{"address": "{{sdpcHost}}", "type": "lan"}
								]
							}]
						}
					}
				}
			}
		}
	}`)

	response, err := ParseResource(resource, "vpn.example.com")
	if err != nil {
		t.Fatalf("ParseResource() error = %v", err)
	}
	nodes := response.nodes
	if got, want := nodes.groups["group"].WAN, []string{"wan.example.com:441", "[2001:db8::1]:441"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("WAN nodes = %v, want %v", got, want)
	}
	if got, want := nodes.groups["group"].LAN, []string{"[2001:db8::2]:443", "vpn.example.com:441"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("LAN nodes = %v, want %v", got, want)
	}
}

func TestNodeProbeScoreAcceptsPartialReachabilityWithLossPenalty(t *testing.T) {
	partial := nodeProbeResult{Counter: 3, SuccessCounter: 2, TotalDuration: 40 * time.Millisecond}
	stable := nodeProbeResult{Counter: 3, SuccessCounter: 3, TotalDuration: 150 * time.Millisecond}
	partialScore, reachable := nodeProbeScore(partial)
	if !reachable {
		t.Fatal("partially reachable node was rejected")
	}
	stableScore, reachable := nodeProbeScore(stable)
	if !reachable {
		t.Fatal("stable node was rejected")
	}
	if partialScore <= stableScore {
		t.Fatalf("partial score %s should be worse than stable score %s", partialScore, stableScore)
	}
	if _, reachable := nodeProbeScore(nodeProbeResult{Counter: 3}); reachable {
		t.Fatal("unreachable node was accepted")
	}
}

func TestSelectBestNodesPrefersReachableWAN(t *testing.T) {
	nodeGroups := map[string]NodeGroup{
		"group": {
			WAN: []string{"wan-a:441", "wan-b:441"},
			LAN: []string{"lan-a:441"},
		},
	}
	wanNodeGroups := map[string][]string{"group": {"wan-a:441", "wan-b:441"}}
	var probed []map[string][]string

	got := selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		probed = append(probed, nodeGroups)
		return map[string]string{"group": "wan-b:441"}
	})

	if got["group"] != "wan-b:441" {
		t.Fatalf("selected node = %q, want reachable WAN node", got["group"])
	}
	if len(probed) != 1 || !reflect.DeepEqual(probed[0], wanNodeGroups) {
		t.Fatalf("probed node groups = %v, want only WAN nodes", probed)
	}
}

func TestSelectBestNodesFallsBackToLANWhenWANUnreachable(t *testing.T) {
	nodeGroups := map[string]NodeGroup{
		"group": {
			WAN: []string{"wan-a:441"},
			LAN: []string{"lan-a:441", "lan-b:441"},
		},
	}
	wanNodeGroups := map[string][]string{"group": {"wan-a:441"}}
	lanNodeGroups := map[string][]string{"group": {"lan-a:441", "lan-b:441"}}
	var probed []map[string][]string

	got := selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		probed = append(probed, nodeGroups)
		if reflect.DeepEqual(nodeGroups, lanNodeGroups) {
			return map[string]string{"group": "lan-b:441"}
		}
		return map[string]string{}
	})

	if got["group"] != "lan-b:441" {
		t.Fatalf("selected node = %q, want reachable LAN node", got["group"])
	}
	wantProbed := []map[string][]string{wanNodeGroups, lanNodeGroups}
	if !reflect.DeepEqual(probed, wantProbed) {
		t.Fatalf("probed node groups = %v, want %v", probed, wantProbed)
	}
}

func TestSelectBestNodesOmitsGroupWhenNoNodeReachable(t *testing.T) {
	got := selectBestNodes(
		map[string]NodeGroup{
			"group": {
				WAN: []string{"wan-a:441"},
				LAN: []string{"lan-a:441"},
			},
		},
		func(map[string][]string) map[string]string {
			return map[string]string{}
		},
	)

	if _, ok := got["group"]; ok {
		t.Fatalf("selected unreachable node %q", got["group"])
	}
}

func TestRetainNodeSelectionsAfterPartialOrFailedProbe(t *testing.T) {
	catalog := nodeCatalog{
		major: "major",
		groups: map[string]NodeGroup{
			"major":   {WAN: []string{"major:443"}},
			"updated": {WAN: []string{"old:443", "new:443"}},
			"removed": {WAN: []string{"replacement:443"}},
		},
	}
	old := nodeSnapshot{major: "major", addresses: map[string]string{
		"major": "major:443", "updated": "old:443", "removed": "revoked:443", "deleted-group": "deleted:443",
	}}
	for _, tt := range []struct{ probed, want map[string]string }{
		{nil, map[string]string{"major": "major:443", "updated": "old:443"}},
		{map[string]string{"updated": "new:443"}, map[string]string{"major": "major:443", "updated": "new:443"}},
	} {
		next := retainNodeSelections(catalog, old, tt.probed)
		if !reflect.DeepEqual(next.addresses, tt.want) || next.nodeForGroup("unknown") != "major:443" {
			t.Fatalf("addresses after refresh = %v, want %v", next.addresses, tt.want)
		}
	}
	if old.addresses["updated"] != "old:443" {
		t.Fatal("node refresh modified a published snapshot")
	}
}

func TestPickProbedNodeHasIncumbentHysteresis(t *testing.T) {
	nodes := []string{"incumbent", "candidate"}
	result := func(score time.Duration) nodeProbeResult {
		if score == 0 {
			return nodeProbeResult{Counter: 3}
		}
		return nodeProbeResult{Counter: 3, SuccessCounter: 3, TotalDuration: 3 * score}
	}
	for _, tt := range []struct {
		incumbent, candidate time.Duration
		want                 string
	}{
		{30 * time.Millisecond, 25 * time.Millisecond, "incumbent"},
		{200 * time.Millisecond, 175 * time.Millisecond, "incumbent"},
		{50 * time.Millisecond, 20 * time.Millisecond, "candidate"},
		{0, 25 * time.Millisecond, "candidate"},
	} {
		got, _, _ := pickProbedNode(nodes, []nodeProbeResult{result(tt.incumbent), result(tt.candidate)}, nodes[0])
		if got != tt.want {
			t.Fatalf("selecting from %v/%v: got %s, want %s", tt.incumbent, tt.candidate, got, tt.want)
		}
	}
}
