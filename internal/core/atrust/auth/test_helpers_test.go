// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTLSTestSession(server *httptest.Server) *Session {
	return NewSession(strings.TrimPrefix(server.URL, "https://"), nil)
}

func TestNewSessionUsesTLSKeyLogWriter(t *testing.T) {
	writer := new(strings.Builder)
	session := NewSession("vpn.example.com", writer)
	transport, ok := session.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", session.client.Transport)
	}
	if transport.TLSClientConfig.KeyLogWriter != writer {
		t.Fatal("session transport did not preserve the TLS key-log writer")
	}
}
