// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
)

func TestErrorCodeClassification(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{context.DeadlineExceeded, "connection"},
		{&atrust.SetupError{Stage: atrust.SetupSignIn, Err: context.DeadlineExceeded}, "sign-in"},
		{x509.UnknownAuthorityError{}, "gateway-missing-issuer"},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, "gateway-missing-issuer"},
		{x509.CertificateInvalidError{Reason: x509.Expired}, "gateway-certificate-invalid"},
		{x509.HostnameError{Host: "vpn1.hust.edu.cn"}, "gateway-hostname-mismatch"},
		{&tls.CertificateVerificationError{Err: errors.New("other")}, "gateway-certificate"},
		{errors.Join(auth.ErrSessionInvalid, x509.UnknownAuthorityError{}), "session-expired"},
		{errors.Join(errTUN, x509.UnknownAuthorityError{}), "vpn-interface"},
	} {
		if got := errorCode(tc.err); got != tc.want {
			t.Errorf("errorCode(%T)=%q, want %q", tc.err, got, tc.want)
		}
	}
}
