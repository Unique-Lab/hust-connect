// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/log"
)

type Options struct {
	IssuerCachePath  string
	OnStage          func(atrust.SetupStage) error
	Gateway          string
	RootCAs          *x509.CertPool
	TunnelServerName string
	LoginMethod      auth.LoginMethod
	ChallengeHandler authchallenge.Handler
	ClientData       []byte
	SaveClientData   func(data []byte, resumed bool) error
	// UnderlayDialer must bypass the TUN for both socket connections and any
	// hostname resolution it performs. Required when serving TUN traffic.
	UnderlayDialer atrust.UnderlayDialer
	// PublicDNS is a reachable DNS server outside the TUN. Its queries use
	// UnderlayDialer. Required when serving TUN traffic.
	PublicDNS netip.AddrPort
	// UpstreamProxy optionally forwards non-campus TCP traffic to an HTTP or
	// SOCKS5 proxy (e.g. "http://127.0.0.1:7890" or "socks5://127.0.0.1:7890").
	// Campus resources and gateway/tunnel connections bypass this proxy.
	UpstreamProxy string
}

type Connection struct {
	lifecycle context.Context
	cancel    context.CancelCauseFunc
	closeOnce sync.Once
	control   *atrust.Control
	transport transportLifecycle
	router    *Router
	tunReady  bool
}

// Connect starts the aTrust session and routing policy.
func Connect(ctx context.Context, options Options) (*Connection, error) {
	host, portText, err := net.SplitHostPort(options.Gateway)
	if err != nil || host == "" || strings.ContainsAny(host, "/?#@\\ \t\r\n") {
		return nil, errors.New("aTrust gateway must be a host and port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("aTrust gateway port must be between 1 and 65535")
	}

	underlay := options.UnderlayDialer
	if underlay == nil {
		underlay = &net.Dialer{}
	}
	upstreamBase := underlay.DialContext
	if isLoopbackUpstream(options.UpstreamProxy) {
		var localDialer net.Dialer
		upstreamBase = localDialer.DialContext
	}
	upstream, err := newUpstreamDialer(options.UpstreamProxy, upstreamBase)
	if err != nil {
		return nil, err
	}
	var resolver *net.Resolver
	if options.PublicDNS.IsValid() {
		if options.UnderlayDialer == nil || options.PublicDNS.Port() == 0 || options.PublicDNS.Addr().IsUnspecified() {
			return nil, errors.New("public DNS requires a server IP and port and an underlay dialer")
		}
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return underlay.DialContext(ctx, network, options.PublicDNS.String())
		}}
	}
	control, resources, setup, err := atrust.StartControl(atrust.ControlOptions{
		Context: ctx, UnderlayDialer: underlay, RootCAs: options.RootCAs, TunnelServerName: options.TunnelServerName,
	}, atrust.SetupOptions{
		OnStage: options.OnStage, IssuerCachePath: options.IssuerCachePath,
		ServerAddress: host, ServerPort: port, LoginMethod: options.LoginMethod,
		ClientData: options.ClientData, BestNodesRefreshInterval: 5 * time.Minute,
		ChallengeHandler: options.ChallengeHandler, SessionRefreshInterval: 30 * time.Minute,
		SaveClientData: options.SaveClientData,
	})
	if err != nil {
		return nil, err
	}
	snapshot, err := compileSessionPolicy(resources)
	if err != nil {
		cause := context.Cause(control.Context())
		control.Close()
		if cause != nil {
			return nil, cause
		}
		return nil, err
	}
	transport := atrust.NewDataPlane(ctx, setup)
	router := newSessionRouter(transport, snapshot, underlay.DialContext, resolver)
	router.upstream = upstream
	c := joinPlanes(control, transport, router, resolver != nil)
	if err := c.Err(); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

type transportLifecycle interface {
	Done() <-chan struct{}
	Err() error
	Close()
	Stats() atrust.TransportStats
}

// joinPlanes links terminal events only. Transient probe and refresh failures
// stay local to Control and must not interrupt active traffic.
func joinPlanes(control *atrust.Control, transport transportLifecycle, router *Router, tunReady bool) *Connection {
	lifecycle, cancel := context.WithCancelCause(control.Context())
	c := &Connection{
		lifecycle: lifecycle, cancel: cancel, control: control,
		transport: transport, router: router, tunReady: tunReady,
	}
	go func() {
		select {
		case <-lifecycle.Done():
		case <-transport.Done():
			cause := context.Cause(control.Context())
			if cause == nil {
				cause = fmt.Errorf("aTrust transport: %w", transport.Err())
			}
			cancel(cause)
		}
		c.Close()
	}()
	return c
}

// DialContext applies the current gateway's resource and DNS policy.
func (c *Connection) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ctx = log.StartRouteTrace(ctx, "proxy", c.router.policy.generation)
	if err := context.Cause(c.lifecycle); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifecycle, cancel)
	defer stop()
	return c.router.dialContext(dialCtx, network, address)
}

// Done is closed when the session, transport, or caller ends the connection.
func (c *Connection) Done() <-chan struct{} {
	return c.lifecycle.Done()
}

// Err reports the connection's reason for stopping.
func (c *Connection) Err() error {
	return context.Cause(c.lifecycle)
}

func (c *Connection) Close() {
	c.closeOnce.Do(func() {
		c.cancel(context.Canceled)
		c.router.Close()
		c.transport.Close()
		c.control.Close()
	})
}
