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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxiesUseCoreDialer(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Host, r.URL.RawQuery)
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
			const query = "filters=red;green&count=10&filters=%3b%20+&empty="
			resp, err := client.Get("http://" + destination + "/?" + query)
			if err != nil {
				t.Fatal(err)
			}
			assertBody(t, resp, destination+query)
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

func TestHTTPProxyReusesConcurrentUpstreamConnections(t *testing.T) {
	const requests = 8
	arrived := make(chan struct{}, requests)
	release := map[string]chan struct{}{"/1": make(chan struct{}), "/2": make(chan struct{})}
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release[r.URL.Path]:
		}
	}))
	defer upstream.Close()

	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	var dials atomic.Int32
	go func() {
		done <- listeners.Serve(ctx, func(ctx context.Context, network, _ string) (net.Conn, error) {
			dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: listeners.http.Addr().String()})}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, path := range []string{"/1", "/2"} {
		errs := make(chan error, requests)
		for range requests {
			go func() {
				resp, err := client.Get("http://reuse.test" + path)
				if err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				errs <- err
			}()
		}
		timeout := time.After(4 * time.Second)
		for range requests {
			select {
			case <-arrived:
			case <-timeout:
				t.Fatal("requests did not reach the upstream concurrently")
			}
		}
		close(release[path])
		for range requests {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := dials.Load(); got != requests {
		t.Fatalf("upstream dials = %d, want %d across both waves", got, requests)
	}
}

func assertBody(t *testing.T, response *http.Response, want string) {
	t.Helper()
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(data) != want {
		t.Fatalf("response = %d %q, %v", response.StatusCode, data, err)
	}
}

type delayedCloseConn struct {
	net.Conn
	entered, release chan struct{}
	once             sync.Once
}

func (c *delayedCloseConn) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestServeWaitsForHTTPConnectCleanup(t *testing.T) {
	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	left, right := net.Pipe()
	defer right.Close()
	upstream := &delayedCloseConn{Conn: left, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(upstream.release) })
	defer release()
	done := make(chan error, 1)
	go func() {
		done <- listeners.Serve(ctx, func(context.Context, string, string) (net.Conn, error) {
			return upstream, nil
		})
	}()
	conn, err := net.DialTimeout("tcp", listeners.http.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = fmt.Fprint(conn, "CONNECT campus.test:443 HTTP/1.1\r\nHost: campus.test:443\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT response %v, err %v", res, err)
	}
	cancel()
	select {
	case <-upstream.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("CONNECT did not receive cancellation")
	}
	select {
	case err := <-done:
		t.Fatalf("Serve returned before CONNECT closed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after CONNECT closed")
	}
}

type firstConnListener struct {
	net.Listener
	first net.Conn
}

func (l *firstConnListener) Accept() (net.Conn, error) {
	if l.first != nil {
		conn := l.first
		l.first = nil
		return conn, nil
	}
	return l.Listener.Accept()
}

func TestServeStopsBackpressuredHTTPUpgrade(t *testing.T) {
	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	client, downstream := net.Pipe()
	defer client.Close()
	defer downstream.Close()
	listeners.http = &firstConnListener{Listener: listeners.http, first: downstream}
	upstream, origin := net.Pipe()
	defer origin.Close()
	defer upstream.Close()
	deadline := time.Now().Add(3 * time.Second)
	_ = origin.SetDeadline(deadline)
	_ = client.SetDeadline(deadline)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- listeners.Serve(ctx, func(context.Context, string, string) (net.Conn, error) {
			return upstream, nil
		})
	}()
	originResult := make(chan error, 1)
	go func() {
		_, err := http.ReadRequest(bufio.NewReader(origin))
		if err == nil {
			_, err = fmt.Fprint(origin, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		}
		originResult <- err
	}()
	if _, err := fmt.Fprint(client, "GET http://campus.test/ws HTTP/1.1\r\nHost: campus.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
	if err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("Upgrade response %v, err %v", res, err)
	}
	if err := <-originResult; err != nil {
		t.Fatal(err)
	}
	// The unbuffered downstream cannot accept the payload until the client reads.
	if _, err := fmt.Fprint(origin, "upgraded payload"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop while the upgraded client was backpressured")
	}
}

func TestConnectReplyAfterClientHalfClose(t *testing.T) {
	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- listeners.Serve(ctx, func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, origin.Addr().String())
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	c, err := net.DialTimeout("tcp", listeners.http.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	fmt.Fprint(c, "CONNECT campus.test:80 HTTP/1.1\r\nHost: campus.test:80\r\n\r\nrequest")
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	origin.(*net.TCPListener).SetDeadline(deadline)
	peer, err := origin.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetDeadline(deadline)
	if data, err := io.ReadAll(peer); err != nil || string(data) != "request" {
		t.Fatalf("request %q: %v", data, err)
	}
	fmt.Fprintln(peer, "reply")
	if line, err := r.ReadString('\n'); err != nil || line != "reply\n" {
		t.Fatalf("reply %q: %v", line, err)
	}
}

// A streaming origin can send the first part of its response before the
// transport has finished reading the incoming POST body.
func TestProxyDuplexPOST(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.EnableFullDuplex(); err != nil {
			t.Error(err)
			return
		}
		if _, err := io.CopyN(io.Discard, r.Body, 4096); err != nil {
			return
		}
		io.WriteString(w, "ready\n")
		if err := rc.Flush(); err != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, r.Body, 4096); err != nil {
			return
		}
		io.WriteString(w, "done\n")
	}))
	defer origin.Close()
	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listeners.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- listeners.Serve(ctx, (&net.Dialer{}).DialContext) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	c, err := net.DialTimeout("tcp", listeners.http.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(c, "POST %s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 8192\r\n\r\n", origin.URL, origin.Listener.Addr())
	block := make([]byte, 4096)
	if _, err = c.Write(block); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("waiting for early response: %v", err)
	}
	defer resp.Body.Close()
	first := make([]byte, 6)
	if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "ready\n" {
		t.Fatalf("early response %q: %v", first, err)
	}
	if _, err = c.Write(block); err != nil {
		t.Fatal(err)
	}
	if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != "done\n" {
		t.Fatalf("final response %q: %v", rest, err)
	}
}
