// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
)

// ConnectionError describes shared failure facts without private error details.
// Frontends retain their own precedence, platform errors and messages.
type ConnectionError struct {
	Stage                                atrust.SetupStage
	Certificate, Timeout, SessionInvalid bool
}

// ClassifyConnectionError inspects wrapped and joined connection errors.
func ClassifyConnectionError(err error) ConnectionError {
	var setup *atrust.SetupError
	var timeout net.Error
	var verification *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	info := ConnectionError{
		Certificate:    errors.As(err, &verification) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid),
		Timeout:        errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()),
		SessionInvalid: errors.Is(err, auth.ErrSessionInvalid),
	}
	if errors.As(err, &setup) {
		info.Stage = setup.Stage
	}
	return info
}
