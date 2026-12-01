// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"context"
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
	"github.com/HIkaede/hust-connect/internal/core/dial"
	"github.com/HIkaede/hust-connect/internal/core/log"
	"github.com/HIkaede/hust-connect/internal/core/resolve"
	"github.com/HIkaede/hust-connect/internal/core/stack/gvisor"
)

type Options struct {
	Gateway          string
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
	resolver  *resolve.Resolver
	dialer    *dial.Dialer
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
		Context:        ctx,
		UnderlayDialer: &net.Dialer{},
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
	dnsResource, _ := vpn.DNSResource()
	remoteDNS, _ := vpn.DNSServer()
	var secondaryDNS string
	if servers, _ := vpn.DNSServers(); len(servers) > 1 {
		secondaryDNS = servers[1]
	}
	if remoteDNS != "" {
		log.Printf("Use DNS server %s provided by gateway", remoteDNS)
	}
	resolver := resolve.NewResolver(vpnStack, remoteDNS, secondaryDNS, 3600, domainResources, dnsResource, remoteDNS != "")
	ipResources, _ := vpn.IPResources()

	lifecycle, cancel := context.WithCancelCause(vpn.Context())
	c := &Connection{
		lifecycle: lifecycle,
		cancel:    cancel,
		vpn:       vpn,
		stack:     vpnStack,
		resolver:  resolver,
		dialer:    dial.NewDialer(vpnStack, resolver, ipResources),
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
	return c.dialer.Dial(dialCtx, network, address)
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
		c.resolver.Close()
		c.vpn.Close()
		c.stack.Close()
	})
	return nil
}
