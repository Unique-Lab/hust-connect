// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import "testing"

func TestNormalizePolicyDomainPreservesWildcardBoundary(t *testing.T) {
	if got := normalizePolicyDomain("*.example.com"); got != ".example.com" {
		t.Fatalf("wildcard domain = %q", got)
	}
	if got := normalizePolicyDomain("api.*.example.com"); got != "" {
		t.Fatalf("unsupported wildcard domain = %q, want empty", got)
	}
}
