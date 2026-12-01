// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTunnelTLSConfigMatchesOfficialTransport(t *testing.T) {
	config := tunnelTLSConfig(nil)

	if !config.InsecureSkipVerify {
		t.Fatal("tunnel certificate verification must be disabled")
	}
	if !config.SessionTicketsDisabled {
		t.Fatal("tunnel TLS session tickets must be disabled")
	}
	if config.VerifyConnection != nil || config.VerifyPeerCertificate != nil {
		t.Fatal("official tunnel transport does not install certificate verification callbacks")
	}
	if config.MinVersion != 0 || config.MaxVersion != 0 {
		t.Fatal("official tunnel transport does not override Go's TLS version defaults")
	}
}

func TestTunnelTLSConfigUsesKeyLogWriter(t *testing.T) {
	var writer bytes.Buffer
	config := tunnelTLSConfig(&writer)
	if config.KeyLogWriter != &writer {
		t.Fatal("tunnel TLS config did not receive the client key-log writer")
	}
}

func TestDialTLSContextUsesCallerKeyLogWriter(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	dialer := &net.Dialer{}
	var keyLog bytes.Buffer
	base := &tls.Config{
		InsecureSkipVerify: true,
		KeyLogWriter:       &keyLog,
	}
	conn, err := dialTLSContext(t.Context(), dialer, "tcp", server.Listener.Addr().String(), base)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if base.ServerName != "" {
		t.Fatalf("dialTLSContext mutated caller config ServerName to %q", base.ServerName)
	}
	if !strings.Contains(keyLog.String(), "CLIENT_") {
		t.Fatalf("key log does not contain client secrets: %q", keyLog.String())
	}
}
