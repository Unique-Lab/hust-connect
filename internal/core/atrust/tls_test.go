// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHandshakeCancellationInterruptsInitialWrite(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, result := make(chan struct{}), make(chan error, 1)
	go func() {
		result <- withHandshakeDeadline(ctx, conn, func() error {
			close(started)
			return writeTCPTunnelInitialMessages(conn, []byte("auth"), []byte("destination"))
		})
	}()
	<-started
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handshake error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake write remained blocked after cancellation")
	}
}

func TestTunnelTLSConfigUsesUpstreamDefaults(t *testing.T) {
	config := (&Client{}).tunnelTLSConfig()

	if !config.InsecureSkipVerify {
		t.Fatal("default tunnel TLS should match upstream compatibility behavior")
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
	config := (&Client{tlsKeyLogWriter: &writer}).tunnelTLSConfig()
	if config.KeyLogWriter != &writer {
		t.Fatal("tunnel TLS config did not receive the client key-log writer")
	}
}

func TestDialTLSContextUsesCallerKeyLogWriter(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	dialer := &net.Dialer{}
	var keyLog bytes.Buffer
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	base := &tls.Config{
		RootCAs:      roots,
		KeyLogWriter: &keyLog,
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

func TestTunnelTLSWithDefaultAndExplicitTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, tt := range []struct {
		name, identity string
		roots          *x509.CertPool
		wantOK         bool
	}{
		{"default compatibility", "", nil, true},
		{"system distrusts test CA when a name is configured", server.Certificate().DNSNames[0], nil, false},
		{"unrelated explicit roots", "", x509.NewCertPool(), false},
		{"advertised IP", "", roots, true},
		{"configured DNS name", server.Certificate().DNSNames[0], roots, true},
		{"wrong DNS name", "wrong.invalid", roots, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := NewClient(ClientOptions{RootCAs: tt.roots, TunnelServerName: tt.identity})
			defer c.Close()
			conn, err := dialTLSContext(t.Context(), &net.Dialer{}, "tcp", server.Listener.Addr().String(), c.tunnelTLSConfig())
			if conn != nil {
				conn.Close()
			}
			if (err == nil) != tt.wantOK {
				t.Fatalf("TLS handshake error = %v, want success %t", err, tt.wantOK)
			}
		})
	}
}
