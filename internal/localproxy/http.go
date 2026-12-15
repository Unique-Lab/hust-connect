// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"github.com/Unique-Lab/hust-connect/internal/relay"

	"context"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/log"
)

func newHTTPProxy(ctx context.Context, dial DialContext) (*http.Server, func()) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dial
	transport.MaxConnsPerHost = 50
	transport.MaxIdleConnsPerHost = 10
	transport.ResponseHeaderTimeout = 30 * time.Second

	errorLog := log.New(nil, log.Warn, "proxy")
	forward := &httputil.ReverseProxy{
		ErrorLog:  errorLog,
		Transport: transport,
		Rewrite: func(req *httputil.ProxyRequest) {
			req.Out.Host = req.Out.URL.Host
			// This forward proxy routes by host only. Preserve the opaque
			// query even when ReverseProxy removed fields before Rewrite.
			req.Out.URL.RawQuery = req.In.URL.RawQuery
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		},
	}
	type clientConnKey struct{}
	var handlers sync.RWMutex
	web := &http.Server{
		ErrorLog: errorLog,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, clientConnKey{}, conn)
		},
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlers.RLock()
			defer handlers.RUnlock()
			if ctx.Err() != nil {
				return
			}
			if r.Method == http.MethodConnect {
				serveConnect(ctx, w, r, dial)
				return
			}
			if (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" || r.URL.User != nil {
				http.Error(w, "absolute proxy URL required", http.StatusBadRequest)
				return
			}
			if r.Header.Get("Upgrade") != "" {
				// Server.Close cannot reach a hijacked client. ReverseProxy
				// may still be blocked writing to it after upstream closes.
				client := r.Context().Value(clientConnKey{}).(net.Conn)
				stop := context.AfterFunc(ctx, func() { _ = client.Close() })
				defer stop()
			}
			// The transport can still be reading the upload when the origin
			// starts replying. Do not let net/http drain and close the body
			// underneath it on the first response flush.
			if r.Body != http.NoBody {
				if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
					http.Error(w, "cannot stream request", http.StatusInternalServerError)
					return
				}
			}
			forward.ServeHTTP(w, r)
		}),
	}
	cleanup := func() {
		transport.CloseIdleConnections()
	}
	drain := func() {
		// Server.Close does not wait for hijacked handlers. Drain all handlers
		// admitted before cancellation; later arrivals see the canceled context.
		handlers.Lock()
		handlers.Unlock()
		cleanup()
	}
	return web, drain
}

func serveConnect(ctx context.Context, w http.ResponseWriter, r *http.Request, dial DialContext) {
	if host, port, err := net.SplitHostPort(r.Host); err != nil || host == "" || port == "" {
		http.Error(w, "CONNECT requires host:port", http.StatusBadRequest)
		return
	}
	upstream, err := dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, "upstream connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	// The hijacked reader cancels the request context on client EOF.
	// Keep the reply path open until upstream EOF or proxy shutdown.
	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()

	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	relay.TCP(client, upstream, buffered.Reader)
}
