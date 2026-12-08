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
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"time"

	socks5 "github.com/things-go/go-socks5"
)

type DialContext func(context.Context, string, string) (net.Conn, error)

type Listeners struct {
	socks net.Listener
	http  net.Listener
}

func Listen(socksAddr, httpAddr string) (*Listeners, error) {
	socks, err := net.Listen("tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 listen: %w", err)
	}
	web, err := net.Listen("tcp", httpAddr)
	if err != nil {
		_ = socks.Close()
		return nil, fmt.Errorf("HTTP proxy listen: %w", err)
	}
	return &Listeners{socks: socks, http: web}, nil
}

func (l *Listeners) Close() {
	_ = l.socks.Close()
	_ = l.http.Close()
}

func (l *Listeners) Serve(ctx context.Context, dial DialContext) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dial
	transport.MaxConnsPerHost = 50
	transport.MaxIdleConnsPerHost = 10
	transport.ResponseHeaderTimeout = 30 * time.Second
	defer transport.CloseIdleConnections()

	forward := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(req *httputil.ProxyRequest) {
			req.Out.Host = req.Out.URL.Host
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "upstream request failed", http.StatusBadGateway)
		},
	}
	var handlers sync.WaitGroup
	var admission sync.Mutex
	web := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			admission.Lock()
			if ctx.Err() != nil {
				admission.Unlock()
				return
			}
			handlers.Add(1)
			admission.Unlock()
			defer handlers.Done()
			if r.Method == http.MethodConnect {
				serveConnect(w, r, dial)
				return
			}
			if (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" || r.URL.User != nil {
				http.Error(w, "absolute proxy URL required", http.StatusBadRequest)
				return
			}
			if r.Header.Get("Upgrade") == "" {
				forward.ServeHTTP(w, r)
				return
			}
			upgrade := &upgradeResponse{ResponseWriter: w, ctx: ctx}
			defer func() {
				if upgrade.stop != nil {
					upgrade.stop()
				}
			}()
			forward.ServeHTTP(upgrade, r)
		}),
	}

	stop := context.AfterFunc(ctx, func() {
		l.Close()
		_ = web.Close()
	})
	defer stop()
	log.Printf("SOCKS5 proxy listening on %s", l.socks.Addr())
	log.Printf("HTTP proxy listening on %s", l.http.Addr())
	results := make(chan error, 2)
	go func() { results <- serveSOCKS(ctx, l.socks, dial) }()
	go func() { results <- web.Serve(l.http) }()

	err := <-results
	cancelled := ctx.Err() != nil
	cancel()
	// Close synchronously as well so the second server always exits, even if
	// the first failed before cancellation was signaled.
	l.Close()
	_ = web.Close()
	<-results
	// HTTP Close does not wait for hijacked handlers. Synchronize
	// admission after cancellation before waiting for active handlers to drain.
	admission.Lock()
	admission.Unlock()
	handlers.Wait()
	if cancelled && (errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
		return nil
	}
	return err
}

type upgradeResponse struct {
	http.ResponseWriter
	ctx  context.Context
	stop func() bool
}

func (w *upgradeResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *upgradeResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, buffered, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		// ReverseProxy closes the upstream on cancellation. Close the hijacked
		// client too, since an upgrade can be blocked writing to it.
		w.stop = context.AfterFunc(w.ctx, func() { _ = conn.Close() })
	}
	return conn, buffered, err
}

// The core resolves SOCKS5 domain names using the gateway's resource policy.
type coreResolver struct{}

func (coreResolver) Resolve(ctx context.Context, _ string) (context.Context, net.IP, error) {
	return ctx, nil, nil
}

func serveSOCKS(ctx context.Context, listener net.Listener, dial DialContext) error {
	ctx, cancel := context.WithCancel(ctx)
	var active sync.WaitGroup
	defer func() {
		cancel()
		active.Wait()
	}()
	server := socks5.NewServer(
		socks5.WithResolver(coreResolver{}),
		socks5.WithRule(&socks5.PermitCommand{EnableConnect: true}),
		socks5.WithDial(func(_ context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			if tcp, ok := conn.(*net.TCPConn); ok {
				return &socksTCPConn{TCPConn: tcp, stop: stop}, nil
			}
			return &socksConn{Conn: conn, stop: stop}, nil
		}),
	)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		active.Add(1)
		go func() {
			defer active.Done()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			_ = server.ServeConn(conn)
		}()
	}
}

type socksConn struct {
	net.Conn
	stop func() bool
}

// Embedding TCPConn preserves its ReaderFrom and WriterTo fast paths.
type socksTCPConn struct {
	*net.TCPConn
	stop func() bool
}

func (c *socksTCPConn) Close() error {
	c.stop()
	return c.TCPConn.Close()
}

func (c *socksConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (c *socksConn) CloseWrite() error {
	return closeWrite(c.Conn)
}

func closeWrite(conn net.Conn) error {
	if conn, ok := conn.(interface{ CloseWrite() error }); ok {
		return conn.CloseWrite()
	}
	return conn.Close()
}

func serveConnect(w http.ResponseWriter, r *http.Request, dial DialContext) {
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
	stop := context.AfterFunc(r.Context(), func() {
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

	relay := func(dst net.Conn, src io.Reader) {
		if _, err := io.Copy(dst, src); err == nil && closeWrite(dst) == nil {
			return
		}
		_ = client.Close()
		_ = upstream.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay(upstream, buffered.Reader)
	}()
	relay(client, upstream)
	<-done
}
