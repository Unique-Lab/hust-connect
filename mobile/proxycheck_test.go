// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/HIkaede/hust-connect/internal/controller"
)

func TestProxyProbeReturnsStatusWithoutRedirecting(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() || r.URL.Host != "fixture.invalid" || r.URL.Path != "/" {
			t.Errorf("unexpected proxy test request: %s", r.URL)
		}
		if r.UserAgent() != "fixture-browser" {
			t.Error("proxy probe did not use the supplied browser user agent")
		}
		w.Header().Set("Location", "http://fixture.invalid/redirect")
		w.WriteHeader(http.StatusFound)
	}))
	defer proxy.Close()
	endpoint, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	if result := probe(t.Context(), endpoint, "http://fixture.invalid/", "fixture-browser"); result != "HTTP 302" {
		t.Fatalf("probe returned %q", result)
	}
}

func TestOccupiedProxyPortIsReported(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client := NewClient(t.TempDir() + "/state")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := client.session.Start(ctx, controller.Options{
		StateFile: client.statePath,
		SOCKSAddr: "127.0.0.1:0",
		HTTPAddr:  listener.Addr().String(),
	}); err != nil {
		t.Fatal(err)
	}
	for {
		changed := client.session.Changed()
		if client.Status() == "disconnected" {
			if client.LastError() != "proxy-port-in-use" || client.HTTPAddress() != "" || client.SOCKSAddress() != "" {
				t.Fatalf("occupied port was incorrectly exposed: %q", client.LastError())
			}
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("connection did not stop after a proxy port collision")
		}
	}
}

func TestRepeatedStartStopReleasesProxyListeners(t *testing.T) {
	requested := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case requested <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer server.Close()

	bind := func(address string) net.Listener {
		t.Helper()
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		return listener
	}
	first := bind("127.0.0.1:0")
	second := bind("127.0.0.1:0")
	client := NewClient(t.TempDir() + "/state")
	defer client.Stop()
	opts := controller.Options{
		Gateway:   strings.TrimPrefix(server.URL, "https://"),
		StateFile: client.statePath,
		HTTPAddr:  first.Addr().String(),
		SOCKSAddr: second.Addr().String(),
		RootCAs:   server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}
	first.Close()
	second.Close()
	for attempt := 1; attempt <= 10; attempt++ {
		if err := client.session.Start(t.Context(), opts); err != nil {
			t.Fatal(err)
		}
		if err := client.session.Start(t.Context(), opts); err == nil {
			t.Fatal("controller accepted overlapping starts")
		}
		select {
		case <-requested:
		case <-time.After(2 * time.Second):
			t.Fatalf("attempt %d did not reach the local gateway", attempt)
		}
		if !client.Stop() || client.Status() != "disconnected" {
			t.Fatalf("attempt %d did not stop cleanly", attempt)
		}
		bind(opts.HTTPAddr).Close()
		bind(opts.SOCKSAddr).Close()
	}
}
