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
