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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust"
	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
	"github.com/HIkaede/hust-connect/internal/core/routing"
	"github.com/HIkaede/hust-connect/internal/core/stack/gvisor"
)

type Options struct {
	Gateway          string
	RootCAs          *x509.CertPool
	TunnelServerName string
	LoginMethod      auth.LoginMethod
	ChallengeHandler authchallenge.Handler
	ClientData       []byte
	SaveClientData   func([]byte) error
}

type Connection struct {
	lifecycle context.Context
	cancel    context.CancelCauseFunc
	closeOnce sync.Once
	vpn       *atrust.Client
	stack     *gvisor.Stack
	router    *routing.Router
}

// Connect starts the aTrust session and user-space network stack.
func Connect(ctx context.Context, options Options) (*Connection, error) {
	host, portText, err := net.SplitHostPort(options.Gateway)
	if err != nil || host == "" || strings.ContainsAny(host, "/?#@\\ \t\r\n") {
		return nil, errors.New("aTrust gateway must be a host and port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("aTrust gateway port must be between 1 and 65535")
	}

	vpn := atrust.NewClient(atrust.ClientOptions{
		Context:          ctx,
		UnderlayDialer:   &net.Dialer{},
		RootCAs:          options.RootCAs,
		TunnelServerName: options.TunnelServerName,
	})
	if _, err := vpn.SetupContext(ctx, atrust.SetupOptions{
		ServerAddress:            host,
		ServerPort:               port,
		LoginMethod:              options.LoginMethod,
		ClientData:               options.ClientData,
		BestNodesRefreshInterval: 5 * time.Minute,
		ChallengeHandler:         options.ChallengeHandler,
		SessionRefreshInterval:   30 * time.Minute,
		SaveClientData:           options.SaveClientData,
	}); err != nil {
		vpn.Close()
		return nil, fmt.Errorf("set up aTrust session: %w", err)
	}

	vpnStack, err := gvisor.NewStack(vpn)
	if err != nil {
		vpn.Close()
		return nil, fmt.Errorf("set up gVisor stack: %w", err)
	}

	domainResources, _ := vpn.DomainResources()
	servers, _ := vpn.DNSServers()
	index := vpn.ResourceIndex()

	lifecycle, cancel := context.WithCancelCause(vpn.Context())
	c := &Connection{
		lifecycle: lifecycle,
		cancel:    cancel,
		vpn:       vpn,
		stack:     vpnStack,
		router:    routing.New(vpnStack, servers, domainResources, index),
	}
	go func() {
		select {
		case <-lifecycle.Done():
		case <-vpnStack.Done():
			cancel(fmt.Errorf("read aTrust packets: %w", vpnStack.Err()))
		}
		_ = c.Close()
	}()
	return c, nil
}

// DialContext applies the current gateway's resource and DNS policy.
func (c *Connection) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := context.Cause(c.lifecycle); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifecycle, cancel)
	defer stop()
	return c.router.DialContext(dialCtx, network, address)
}

// Done is closed when the session, packet reader, or caller ends the connection.
func (c *Connection) Done() <-chan struct{} {
	return c.lifecycle.Done()
}

// Err reports the connection's reason for stopping.
func (c *Connection) Err() error {
	return context.Cause(c.lifecycle)
}

func (c *Connection) Close() error {
	c.closeOnce.Do(func() {
		c.cancel(context.Canceled)
		c.router.Close()
		c.vpn.Close()
		c.stack.Close()
	})
	return nil
}
