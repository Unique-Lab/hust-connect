// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto/x509"
	"net/http/httptest"
	"strings"
)

func newTLSTestSession(server *httptest.Server) *Session {
	return newTLSTestSessionContext(context.Background(), server)
}

func newTLSTestSessionContext(ctx context.Context, server *httptest.Server) *Session {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return NewSessionContext(ctx, strings.TrimPrefix(server.URL, "https://"), roots, nil, "")
}

func newDefaultTestSession(server string) *Session {
	return NewSessionContext(context.Background(), server, nil, nil, "")
}
