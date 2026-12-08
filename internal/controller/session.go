// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/localproxy"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/state"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

const (
	DefaultGateway      = "vpn1.hust.edu.cn:443"
	DefaultSOCKSAddr    = "127.0.0.1:1080"
	DefaultHTTPAddr     = "127.0.0.1:1081"
	DesktopTUNAvailable = platform.Supported
)

type Options struct {
	Mode             Mode
	Gateway          string
	TunnelServerName string
	StateFile        string
	SOCKSAddr        string
	HTTPAddr         string
	RootCAs          *x509.CertPool
	LoginMethod      auth.LoginMethod
	ChallengeHandler authchallenge.Handler
	TUN              *TUNConfig
}

// TUNConfig contains the device and underlay supplied by the platform.
// Open can supply the device after the gateway's resource routes are known.
type TUNConfig struct {
	Device         core.PacketDevice
	Network        core.TUNOptions
	Open           func(context.Context, []netip.Prefix) (core.PacketDevice, core.TUNOptions, error)
	UnderlayDialer atrust.UnderlayDialer
	PublicDNS      netip.AddrPort
}

type Mode string

const (
	ModeManual      Mode = "manual"
	ModeSystemProxy Mode = "system-proxy"
	ModeTUN         Mode = "tun"
)

var (
	ErrSystemProxyUnavailable = systemproxy.ErrUnavailable
	ErrSystemProxyActive      = systemproxy.ErrActive
	ErrSystemProxyConflict    = systemproxy.ErrConflict
	ErrSystemProxyPrepare     = errors.New("could not prepare the system proxy")
	ErrSystemProxyApply       = errors.New("could not enable the system proxy")
	ErrSystemProxyRestore     = errors.New("could not restore the system proxy")
	ErrProxyRecoveryBlocked   = systemproxy.ErrRecoveryBlocked
	ErrDesktopTUN             = platform.ErrDesktopTUN
)

func RecoverSystemProxy(ctx context.Context) error { return systemproxy.Recover(ctx) }

func RecoverSystemProxyOnStartup(ctx context.Context) error { return systemproxy.RecoverOnStartup(ctx) }

type proxyRestoreError struct{ err error }

func (e *proxyRestoreError) Error() string   { return "restore system proxy: " + e.err.Error() }
func (e *proxyRestoreError) Unwrap() []error { return []error{ErrSystemProxyRestore, e.err} }

// SessionStatus is the actual ingress ready to serve and any nonfatal proxy
// issue. The requested mode remains in Options and Snapshot.
type SessionStatus struct {
	EffectiveMode Mode
	ProxyIssue    error
}

// Run serves one session synchronously until it ends or ctx is canceled.
// In TUN mode it owns the supplied packet device.
func Run(ctx context.Context, opts Options) error {
	return RunWithStatus(ctx, opts, nil)
}

// RunWithStatus is Run with a notification when the effective connection mode
// is ready, including a manual proxy fallback when system proxy setup fails.
func RunWithStatus(ctx context.Context, opts Options, ready func(SessionStatus)) error {
	if opts.Mode == ModeTUN {
		return runTUN(ctx, opts, func() {
			if ready != nil {
				ready(SessionStatus{EffectiveMode: ModeTUN})
			}
		})
	}
	return runProxySession(ctx, opts, ready,
		func(ctx context.Context) (proxyTransaction, error) { return systemproxy.Prepare(ctx) },
		func(ctx context.Context, options core.Options) (proxyConnection, error) {
			return core.Connect(ctx, options)
		})
}

type proxyTransaction interface {
	Apply(context.Context, netip.AddrPort) error
	Rollback() error
	Close() error
}

type proxyConnection interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	Done() <-chan struct{}
	Err() error
	Close() error
}

func runProxySession(ctx context.Context, opts Options, ready func(SessionStatus), prepare func(context.Context) (proxyTransaction, error), connect func(context.Context, core.Options) (proxyConnection, error)) (runErr error) {
	status := SessionStatus{EffectiveMode: ModeManual}
	var proxy proxyTransaction
	var endpoint netip.AddrPort
	if opts.Mode == ModeSystemProxy {
		if _, err := systemproxy.ValidateEndpoint(opts.SOCKSAddr); err != nil {
			return err
		}
		var err error
		endpoint, err = systemproxy.ValidateEndpoint(opts.HTTPAddr)
		if err != nil {
			return err
		}
		proxy, err = prepare(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			status.ProxyIssue = fmt.Errorf("%w: %w", ErrSystemProxyPrepare, err)
			if errors.Is(err, ErrProxyRecoveryBlocked) {
				return status.ProxyIssue
			}
			proxy = nil
		}
		defer func() {
			if proxy == nil {
				return
			}
			if err := proxy.Close(); err != nil {
				if ctx.Err() != nil && runErr == context.Canceled {
					runErr = nil
				}
				runErr = errors.Join(runErr, &proxyRestoreError{err: err})
			}
		}()
	} else if opts.Mode != "" && opts.Mode != ModeManual {
		return fmt.Errorf("unsupported connection mode: %q", opts.Mode)
	}
	connection, err := connectionOptions(opts)
	if err != nil {
		return err
	}
	listeners, err := localproxy.Listen(opts.SOCKSAddr, opts.HTTPAddr)
	if err != nil {
		return err
	}
	defer listeners.Close()

	conn, err := connect(ctx, connection)
	if err != nil {
		return fmt.Errorf("connect to aTrust gateway: %w", err)
	}
	defer conn.Close()

	proxyCtx, cancelProxy := context.WithCancel(ctx)
	defer cancelProxy()
	go func() {
		select {
		case <-conn.Done():
			cancelProxy()
		case <-proxyCtx.Done():
		}
	}()
	if err := conn.Err(); err != nil {
		return err
	}
	if proxy != nil {
		if err := proxy.Apply(proxyCtx, endpoint); err != nil {
			status.ProxyIssue = fmt.Errorf("%w: %w", ErrSystemProxyApply, err)
			if err := proxy.Rollback(); err != nil {
				// Keep serving any local endpoint that still points here.
				// Retain the journal and retry cleanup on session stop.
				status.ProxyIssue = errors.Join(status.ProxyIssue, &proxyRestoreError{err: err})
			} else {
				if err := proxy.Close(); err != nil {
					status.ProxyIssue = errors.Join(status.ProxyIssue, &proxyRestoreError{err: err})
				}
				proxy = nil
			}
		} else {
			status.EffectiveMode = ModeSystemProxy
		}
		if err := conn.Err(); err != nil {
			return err
		}
	}
	if err := proxyCtx.Err(); err != nil {
		return err
	}
	if ready != nil {
		ready(status)
	}
	if err := listeners.Serve(proxyCtx, conn.DialContext); err != nil {
		return err
	}
	return conn.Err()
}

func connectionOptions(opts Options) (core.Options, error) {
	clientData, err := state.Load(opts.StateFile)
	if err != nil {
		return core.Options{}, fmt.Errorf("load session state: %w", err)
	}
	return core.Options{
		Gateway:          opts.Gateway,
		RootCAs:          opts.RootCAs,
		TunnelServerName: opts.TunnelServerName,
		LoginMethod:      opts.LoginMethod,
		ChallengeHandler: opts.ChallengeHandler,
		ClientData:       clientData,
		SaveClientData: func(data []byte) error {
			return state.Save(opts.StateFile, data)
		},
	}, nil
}

func runTUN(ctx context.Context, opts Options, ready func()) (runErr error) {
	config := opts.TUN
	var desktop platform.Platform
	if config == nil {
		var err error
		desktop, err = platform.Prepare(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: %w", ErrDesktopTUN, err)
		}
		config = &TUNConfig{UnderlayDialer: desktop.Dialer, PublicDNS: desktop.PublicDNS}
	} else if config.Device == nil && config.Open == nil {
		return errors.New("TUN mode requires a packet device")
	}
	device := config.Device
	defer func() {
		if device != nil {
			if err := device.Close(); err != nil {
				runErr = errors.Join(runErr, fmt.Errorf("close TUN device: %w", err))
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if config.UnderlayDialer == nil || !config.PublicDNS.IsValid() {
		return errors.New("TUN mode requires a bypass dialer and public DNS")
	}
	connection, err := connectionOptions(opts)
	if err != nil {
		return err
	}
	connection.UnderlayDialer = config.UnderlayDialer
	connection.PublicDNS = config.PublicDNS
	conn, err := core.Connect(ctx, connection)
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return context.Canceled
		}
		return fmt.Errorf("connect to aTrust gateway: %w", err)
	}
	defer conn.Close()
	network := config.Network
	if device == nil {
		prefixes, domains := conn.TUNCapture()
		if config.Open != nil {
			device, network, err = config.Open(ctx, prefixes)
			if err != nil {
				return err
			}
		} else {
			var attachment platform.Attachment
			attachment, err = desktop.Open(ctx, prefixes, domains)
			if err == nil {
				device = desktopPacketDevice{ReadWriteCloser: attachment.Packets, mtu: attachment.MTU}
				network = core.TUNOptions{DNS: attachment.DNS, DomainPrefix: attachment.DomainPrefix}
			}
		}
		if err != nil {
			if err == context.Canceled || err == context.DeadlineExceeded {
				return err
			}
			return fmt.Errorf("%w: %w", ErrDesktopTUN, err)
		}
	}
	ownedDevice := device
	device = nil
	return conn.RunTUN(ctx, ownedDevice, network, ready)
}

type desktopPacketDevice struct {
	io.ReadWriteCloser
	mtu uint32
}

func (d desktopPacketDevice) ReadPacket(p []byte) (int, error)  { return d.Read(p) }
func (d desktopPacketDevice) WritePacket(p []byte) (int, error) { return d.Write(p) }
func (d desktopPacketDevice) MTU() uint32                       { return d.mtu }
