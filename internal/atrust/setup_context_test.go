// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCancelDuringControlStartup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	dial := probeDialFunc(func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	done := make(chan error, 1)
	go func() {
		c, _, _, err := StartControl(ControlOptions{Context: ctx, UnderlayDialer: dial}, SetupOptions{ServerAddress: "vpn.example", ServerPort: 443})
		if c != nil {
			c.Close()
			t.Error("published a canceled control plane")
		}
		done <- err
	}()
	select {
	case <-started:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("setup did not dial")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("startup cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt setup")
	}
}

func TestSetupRejectsMalformedStateBeforeDial(t *testing.T) {
	c := NewControl(ControlOptions{UnderlayDialer: probeDialFunc(func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected dial")
		return nil, net.ErrClosed
	})})
	defer c.Close()
	for _, data := range []string{"", "null", `{"device_id":"secret",`, `{"cookies":"secret"}`} {
		_, _, err := c.setup(SetupOptions{ClientData: []byte(data)})
		if err != ErrInvalidClientData {
			t.Fatalf("expected sanitized format error, got %v", err)
		}
	}
}

func TestSetupFailureReleasesIdleGatewayConnection(t *testing.T) {
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"code":1}`)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c := NewControl(ControlOptions{RootCAs: roots, UnderlayDialer: &net.Dialer{}})
	defer c.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	_, _, err := c.setup(SetupOptions{ServerAddress: addr.IP.String(), ServerPort: addr.Port})
	if err == nil {
		t.Fatal("expected manifest rejection")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("gateway connection remained idle after failed setup")
	}
}

func TestSetupObserverCancellationPrecedesGatewayIO(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, _, _, err := StartControl(ControlOptions{Context: ctx, UnderlayDialer: &net.Dialer{}}, SetupOptions{ServerAddress: "gateway.invalid", ServerPort: 443, OnStage: func(stage SetupStage) error {
		if stage != SetupGateway {
			t.Fatalf("unexpected stage %q", stage)
		}
		return context.Canceled
	}})
	if !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("stage cancellation lost: %v", err)
	}
}
