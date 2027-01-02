// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/Unique-Lab/hust-connect/internal/log"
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

func (l *Listeners) SOCKSAddr() string { return l.socks.Addr().String() }
func (l *Listeners) HTTPAddr() string  { return l.http.Addr().String() }

func (l *Listeners) Serve(ctx context.Context, dial DialContext) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	web, drainHTTP := newHTTPProxy(ctx, dial)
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
	drainHTTP()
	if cancelled && (errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
		return nil
	}
	return err
}
