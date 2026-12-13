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

type blockingUnderlayDialer struct{}

func (blockingUnderlayDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestSetupContextCancellationReachesManifestDial(t *testing.T) {
	client := NewControl(ControlOptions{UnderlayDialer: blockingUnderlayDialer{}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := client.SetupContext(ctx, SetupOptions{ServerAddress: "vpn.example", ServerPort: 443})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SetupContext did not cancel in-flight manifest dial")
	}
}

func TestClientCloseCancelsSetupContext(t *testing.T) {
	client := NewControl(ControlOptions{UnderlayDialer: blockingUnderlayDialer{}})
	done := make(chan error, 1)
	go func() {
		_, _, err := client.SetupContext(context.Background(), SetupOptions{ServerAddress: "vpn.example", ServerPort: 443})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	client.Close()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Control.Close did not cancel in-flight setup")
	}
}

func TestSetupRejectsMalformedStateBeforeDial(t *testing.T) {
	c := NewControl(ControlOptions{UnderlayDialer: probeDialFunc(func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected dial")
		return nil, net.ErrClosed
	})})
	defer c.Close()
	for _, data := range []string{"", "null", `{"device_id":"secret",`, `{"cookies":"secret"}`} {
		_, _, err := c.SetupContext(t.Context(), SetupOptions{ClientData: []byte(data)})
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
	_, _, err := c.SetupContext(t.Context(), SetupOptions{ServerAddress: addr.IP.String(), ServerPort: addr.Port})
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
	c := NewControl(ControlOptions{UnderlayDialer: blockingUnderlayDialer{}})
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, _, err := c.SetupContext(ctx, SetupOptions{ServerAddress: "gateway.invalid", ServerPort: 443, OnStage: func(stage SetupStage) error {
		if stage != SetupGateway {
			t.Fatalf("unexpected stage %q", stage)
		}
		return context.Canceled
	}})
	if !errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("stage cancellation lost: %v", err)
	}
}
