// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
)

func TestClassifyConnectionError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want ConnectionError
	}{
		{"nil", nil, ConnectionError{}},
		{"unknown", errors.New("private remote detail"), ConnectionError{}},
		{"stage", &atrust.SetupError{Stage: atrust.SetupResources, Err: errors.New("private")}, ConnectionError{Stage: atrust.SetupResources}},
		{"deadline", context.DeadlineExceeded, ConnectionError{Timeout: true}},
		{"network timeout", os.ErrDeadlineExceeded, ConnectionError{Timeout: true}},
		{"cancel", context.Canceled, ConnectionError{}},
		{"certificate", x509.UnknownAuthorityError{}, ConnectionError{Certificate: true}},
		{"TLS certificate", &tls.CertificateVerificationError{Err: errors.New("private")}, ConnectionError{Certificate: true}},
		{"session", auth.ErrSessionInvalid, ConnectionError{SessionInvalid: true}},
		{"joined", errors.Join(&atrust.SetupError{Stage: atrust.SetupSignIn, Err: context.DeadlineExceeded}, auth.ErrSessionInvalid), ConnectionError{Stage: atrust.SetupSignIn, Timeout: true, SessionInvalid: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.err
			if err != nil {
				err = fmt.Errorf("wrapped: %w", err)
			}
			if got := ClassifyConnectionError(err); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
