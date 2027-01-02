// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/controller"
)

func TestAndroidSnapshotContract(t *testing.T) {
	for status, want := range map[controller.Status]string{
		controller.Disconnected:  "disconnected",
		controller.Connecting:    "connecting",
		controller.Connected:     "connected",
		controller.Disconnecting: "disconnecting",
	} {
		if got := statusName(status); got != want {
			t.Errorf("status %v: got %q, want %q", status, got, want)
		}
	}
	for _, tc := range []struct {
		err   error
		code  string
		retry bool
	}{
		{nil, "", false},
		{errLoginCanceled, "login-canceled", false},
		{errLoginTimeout, "login-timeout", false},
		{errLoginOrigin, "login-origin", false},
		{errLoginResponse, "login-response", false},
		{auth.ErrSessionInvalid, "session-expired", false},
		{errTUN, "vpn-interface", false},
		{errProtect, "vpn-underlay", true},
		{&tls.CertificateVerificationError{}, "gateway-certificate", false},
		{&atrust.SetupError{Stage: atrust.SetupGateway}, "gateway", true},
		{&atrust.SetupError{Stage: atrust.SetupSignIn}, "sign-in", false},
		{&atrust.SetupError{Stage: atrust.SetupResources}, "resources", true},
		{&atrust.SetupError{Stage: atrust.SetupTunnel}, "tunnel", true},
		{errors.New("offline"), "connection", true},
	} {
		s := ClientSnapshot{errorCode: errorCode(tc.err)}
		if s.ErrorCode() != tc.code || s.Retryable() != tc.retry {
			t.Errorf("want %q retry=%t, got %q retry=%t", tc.code, tc.retry, s.ErrorCode(), s.Retryable())
		}
	}
}

func TestAndroidSnapshotDiagnosticsAndVersion(t *testing.T) {
	s := ClientSnapshot{
		stage:              "running",
		failedAt:           "gateway",
		reason:             "gateway-failed",
		trackedFlows:       7,
		dnsCacheHits:       18,
		dnsCacheMisses:     6,
		refreshes:          3,
		gatewayCheckFailed: true,
		dnsFailed:          true,
		refreshFailed:      false,
	}
	if s.Stage() != "running" || s.FailedAt() != "gateway" || s.Reason() != "gateway-failed" {
		t.Fatalf("unexpected stage fields: %q %q %q", s.Stage(), s.FailedAt(), s.Reason())
	}
	if s.TrackedFlows() != 7 || s.DNSCacheHits() != 18 || s.DNSCacheMisses() != 6 || s.Refreshes() != 3 {
		t.Fatalf("unexpected metric fields: flows=%d hits=%d misses=%d refreshes=%d",
			s.TrackedFlows(), s.DNSCacheHits(), s.DNSCacheMisses(), s.Refreshes())
	}
	if !s.GatewayCheckFailed() || !s.DNSFailed() || s.RefreshFailed() {
		t.Fatalf("unexpected health flags: gateway=%t dns=%t refresh=%t",
			s.GatewayCheckFailed(), s.DNSFailed(), s.RefreshFailed())
	}
	if BuildVersion() == "" {
		t.Fatal("BuildVersion returned empty string")
	}
}
