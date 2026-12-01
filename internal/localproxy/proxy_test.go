// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestProxiesUseCoreDialer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Host)
	}))
	defer upstream.Close()

	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()

	const destination = "campus.test:80"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- listeners.Serve(ctx, func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != destination {
				return nil, fmt.Errorf("unexpected dial %s %s", network, address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop after cancellation")
		}
	}()

	for _, p := range []struct{ name, scheme, addr string }{
		{"SOCKS5", "socks5", listeners.socks.Addr().String()},
		{"HTTP", "http", listeners.http.Addr().String()},
	} {
		t.Run(p.name, func(t *testing.T) {
			transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: p.scheme, Host: p.addr})}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			resp, err := client.Get("http://" + destination + "/")
			if err != nil {
				t.Fatal(err)
			}
			assertBody(t, resp, destination)
		})
	}

	t.Run("HTTP CONNECT with buffered payload", func(t *testing.T) {
		conn, err := net.DialTimeout("tcp", listeners.http.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}

		fmt.Fprintf(conn, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\nGET / HTTP/1.1\r\nHost: %[1]s\r\n\r\n", destination)
		buffered := bufio.NewReader(conn)
		established, err := http.ReadResponse(buffered, &http.Request{Method: http.MethodConnect})
		if err != nil || established.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT = %v, %v", established, err)
		}
		resp, err := http.ReadResponse(buffered, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		assertBody(t, resp, destination)

		cancel()
		if _, err := buffered.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("CONNECT after cancellation = %v", err)
		}
	})
}

func assertBody(t *testing.T, response *http.Response, want string) {
	t.Helper()
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(data) != want {
		t.Fatalf("response = %d %q, %v", response.StatusCode, data, err)
	}
}
