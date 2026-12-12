// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestMixedProxyPressure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer upstream.Close()
	l, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const perProtocol = 48
	const total = perProtocol * 2
	admitted := make(chan time.Time, total)
	var active atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- l.Serve(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == "healthy.test:80" {
				return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
			}
			active.Add(1)
			defer active.Add(-1)
			admitted <- time.Now()
			<-ctx.Done()
			return nil, ctx.Err()
		})
	}()
	// Keep both sets of connection attempts in the core dialer until shutdown.
	start := time.Now()
	for i := range total {
		listener := l.http
		request := []byte("CONNECT busy.test:443 HTTP/1.1\r\nHost: busy.test:443\r\n\r\n")
		if i%2 != 0 {
			listener = l.socks
			// No authentication, CONNECT 192.0.2.1:443.
			request = []byte{5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 1, 187}
		}
		c, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write(request); err != nil {
			t.Fatal(err)
		}
	}
	timeout := time.After(5 * time.Second)
	oldest := time.Now()
	for i := range total {
		select {
		case when := <-admitted:
			if when.Before(oldest) {
				oldest = when
			}
		case <-timeout:
			t.Fatalf("only %d/%d dials admitted", i, total)
		}
	}
	t.Logf("HTTP CONNECT=%d SOCKS=%d active=%d not admitted=%d fill=%s", perProtocol, perProtocol, active.Load(), total-active.Load(), time.Since(start))
	for scheme, listener := range map[string]net.Listener{"http": l.http, "socks5": l.socks} {
		tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: scheme, Host: listener.Addr().String()}), DisableKeepAlives: true}
		client := http.Client{Transport: tr, Timeout: 5 * time.Second}
		before := time.Now()
		resp, err := client.Get("http://healthy.test/")
		if err != nil {
			t.Fatal(err)
		}
		assertBody(t, resp, "ok")
		t.Logf("%s healthy request=%s", scheme, time.Since(before))
	}
	if active.Load() != total {
		t.Fatal("blocked dials ended before cancellation")
	}
	before := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy shutdown stalled")
	}
	t.Logf("oldest dial=%v cancellation=%v remaining=%d", before.Sub(oldest), time.Since(before), active.Load())
	if active.Load() != 0 {
		t.Fatal("dial outlived proxy")
	}
}
