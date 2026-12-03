// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func TestMatchDomainResourceSelectsPortAndProtocol(t *testing.T) {
	resources := []DomainResource{
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "https"},
		{PortMin: 80, PortMax: 80, Protocol: "all", AppID: "http"},
	}

	tests := []struct {
		name    string
		network string
		port    int
		wantID  string
	}{
		{name: "https", network: "tcp", port: 443, wantID: "https"},
		{name: "all protocol", network: "udp", port: 80, wantID: "http"},
		{name: "wrong port", network: "tcp", port: 22},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resource, ok := SelectDomainTunnel(resources, test.network, test.port, nil)
			if ok != (test.wantID != "") || resource.AppID != test.wantID {
				t.Fatalf("MatchDomainResource() = (%#v, %v), want AppID %q", resource, ok, test.wantID)
			}
		})
	}
}

func TestMatchDomainResourceIgnoresPortForICMP(t *testing.T) {
	resource, ok := SelectDomainTunnel([]DomainResource{{Protocol: "icmp", AppID: "ping"}}, "icmp", -1, nil)
	if !ok || resource.AppID != "ping" {
		t.Fatalf("MatchDomainResource() = (%#v, %v), want ICMP match", resource, ok)
	}
}

func TestDomainTCPSelectionPrefersTCPTunnelResource(t *testing.T) {
	resources := []DomainResource{
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "l3-app", EnableTCPPrefL3: true},
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "tcp-app"},
	}
	resource, ok := SelectDomainTunnel(resources, "tcp", 443, nil)
	if !ok || resource.AppID != "tcp-app" {
		t.Fatalf("TCP tunnel domain match = (%#v, %t), want tcp-app", resource, ok)
	}
}
