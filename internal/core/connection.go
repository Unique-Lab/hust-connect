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

	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

type Options struct {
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
}

type Connection struct {
	lifecycle context.Context
	cancel    context.CancelCauseFunc
	closeOnce sync.Once
	control   *atrust.Control
	data      dataSession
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

	underlay := options.UnderlayDialer
	if underlay == nil {
		underlay = &net.Dialer{}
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
	control, resources, setup, err := startControl(ctx, options, underlay, host, port)
	if err != nil {
		return nil, err
	}
	data, err := startData(resources, setup, underlay, resolver)
	if err != nil {
		cause := context.Cause(control.Context())
		control.Close()
		if cause != nil {
			return nil, cause
		}
		return nil, err
	}
	c := joinPlanes(control, data)
	if err := c.Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// startControl publishes one consistent resource and transport configuration.
// Only the control plane owns login, persistence and periodic refreshes.
func startControl(ctx context.Context, options Options, underlay atrust.UnderlayDialer, host string, port int) (*atrust.Control, *atrust.ClientResource, *atrust.TransportSetup, error) {
	control := atrust.NewControl(atrust.ControlOptions{
		Context:          ctx,
		UnderlayDialer:   underlay,
		RootCAs:          options.RootCAs,
		TunnelServerName: options.TunnelServerName,
	})
	resources, setup, err := control.SetupContext(ctx, atrust.SetupOptions{
		OnStage:                  options.OnStage,
		ServerAddress:            host,
		ServerPort:               port,
		LoginMethod:              options.LoginMethod,
		ClientData:               options.ClientData,
		BestNodesRefreshInterval: 5 * time.Minute,
		ChallengeHandler:         options.ChallengeHandler,
		SessionRefreshInterval:   30 * time.Minute,
		SaveClientData:           options.SaveClientData,
	})
	if err != nil {
		control.Close()
		return nil, nil, nil, fmt.Errorf("set up aTrust session: %w", err)
	}

	return control, resources, setup, nil
}

// The data plane consumes a transport setup, never a mutable Control or login options.
type dataSession struct {
	stack    packetStack
	router   *Router
	tunReady bool
}

type packetStack interface {
	Done() <-chan struct{}
	Err() error
	Close()
	Stats() atrust.TransportStats
}

func startData(resources *atrust.ClientResource, setup *atrust.TransportSetup, underlay atrust.UnderlayDialer, resolver *net.Resolver) (dataSession, error) {
	snapshot, err := compileSessionPolicy(resources)
	if err != nil {
		return dataSession{}, err
	}
	transport := atrust.NewDataPlane(setup)
	stack, err := newNodeStack(transport, snapshot)
	if err != nil {
		transport.Close()
		return dataSession{}, fmt.Errorf("set up gVisor stack: %w", err)
	}
	return dataSession{stack: stack, router: newSessionRouter(stack, snapshot, underlay.DialContext, resolver), tunReady: resolver != nil}, nil
}

func (d dataSession) close() {
	d.router.Close()
	d.stack.Close()
}

// joinPlanes links terminal events only. Transient probe and refresh failures
// stay local to Control and must not interrupt active traffic.
func joinPlanes(control *atrust.Control, data dataSession) *Connection {
	lifecycle, cancel := context.WithCancelCause(control.Context())
	c := &Connection{lifecycle: lifecycle, cancel: cancel, control: control, data: data}
	go func() {
		select {
		case <-lifecycle.Done():
		case <-data.stack.Done():
			cause := context.Cause(control.Context())
			if cause == nil {
				cause = fmt.Errorf("read aTrust packets: %w", data.stack.Err())
			}
			cancel(cause)
		}
		_ = c.Close()
	}()
	return c
}

// DialContext applies the current gateway's resource and DNS policy.
func (c *Connection) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ctx = log.StartRouteTrace(ctx, "proxy", c.data.router.policy.generation)
	if err := context.Cause(c.lifecycle); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifecycle, cancel)
	defer stop()
	return c.data.router.dialContext(dialCtx, network, address)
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
		c.data.close()
		c.control.Close()
	})
	return nil
}
