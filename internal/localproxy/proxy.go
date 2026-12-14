// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/log"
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

	closed := make(chan struct{})
	context.AfterFunc(ctx, func() {
		l.Close()
		_ = web.Close()
		close(closed)
	})
	log.Infof("proxy", "SOCKS5 proxy listening on %s", l.socks.Addr())
	log.Infof("proxy", "HTTP proxy listening on %s", l.http.Addr())
	results := make(chan error, 2)
	go func() { results <- serveSOCKS(ctx, l.socks, dial) }()
	go func() { results <- web.Serve(l.http) }()

	err := <-results
	cancelled := ctx.Err() != nil
	cancel()
	<-closed
	<-results
	// Server.Close does not wait for hijacked handlers. Drain all handlers
	// admitted before cancellation; later arrivals see the canceled context.
	handlers.Lock()
	handlers.Unlock()
	if cancelled && (errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
		return nil
	}
	return err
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
		active.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			_ = server.ServeConn(conn)
		})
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
