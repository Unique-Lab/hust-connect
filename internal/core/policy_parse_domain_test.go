// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import "testing"

func TestNormalizePolicyDomainPreservesWildcardBoundary(t *testing.T) {
	if got := normalizePolicyDomain("*.example.com"); got != ".example.com" {
		t.Fatalf("wildcard domain = %q", got)
	}
	if got := normalizePolicyDomain("  *.Example.COM.  "); got != ".example.com" {
		t.Fatalf("normalized wildcard domain = %q", got)
	}
	if got := normalizePolicyDomain("api.*.example.com"); got != "" {
		t.Fatalf("unsupported wildcard domain = %q, want empty", got)
	}
	if got := normalizePolicyDomain("example.com.."); got != "" {
		t.Fatalf("multiple trailing dots = %q, want empty", got)
	}
}
