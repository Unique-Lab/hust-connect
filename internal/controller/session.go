// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/HIkaede/hust-connect/internal/core"
	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
	"github.com/HIkaede/hust-connect/internal/localproxy"
	"github.com/HIkaede/hust-connect/internal/state"
	"github.com/HIkaede/hust-connect/internal/systemproxy"
)

const (
	DefaultGateway   = "vpn1.hust.edu.cn:443"
	DefaultSOCKSAddr = "127.0.0.1:1080"
	DefaultHTTPAddr  = "127.0.0.1:1081"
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
}

type Mode string

const (
	ModeManual      Mode = "manual"
	ModeSystemProxy Mode = "system-proxy"
)

var (
	ErrSystemProxyUnavailable = systemproxy.ErrUnavailable
	ErrSystemProxyActive      = systemproxy.ErrActive
	ErrSystemProxyConflict    = systemproxy.ErrConflict
	ErrSystemProxyApply       = errors.New("could not enable the system proxy")
)

func RecoverSystemProxy(ctx context.Context) error { return systemproxy.Recover(ctx) }

type proxyRestoreError struct{ err error }

func (e *proxyRestoreError) Error() string { return "restore system proxy: " + e.err.Error() }
func (e *proxyRestoreError) Unwrap() error { return e.err }

// Run serves one session synchronously until it ends or ctx is canceled.
func Run(ctx context.Context, opts Options) error {
	return run(ctx, opts, nil)
}

func run(ctx context.Context, opts Options, ready func()) (runErr error) {
	var proxy *systemproxy.Transaction
	if opts.Mode == ModeSystemProxy {
		if _, err := systemproxy.ValidateEndpoint(opts.SOCKSAddr); err != nil {
			return err
		}
		if _, err := systemproxy.ValidateEndpoint(opts.HTTPAddr); err != nil {
			return err
		}
		var err error
		proxy, err = systemproxy.Prepare(ctx)
		if err != nil {
			return err
		}
		defer func() {
			if err := proxy.Close(); err != nil {
				if ctx.Err() != nil && errors.Is(runErr, context.Canceled) {
					runErr = nil
				}
				runErr = errors.Join(runErr, &proxyRestoreError{err: err})
			}
		}()
	} else if opts.Mode != "" && opts.Mode != ModeManual {
		return fmt.Errorf("unsupported connection mode: %q", opts.Mode)
	}
	clientData, err := state.Load(opts.StateFile)
	if err != nil {
		return fmt.Errorf("load session state: %w", err)
	}
	listeners, err := localproxy.Listen(opts.SOCKSAddr, opts.HTTPAddr)
	if err != nil {
		return err
	}
	defer listeners.Close()

	conn, err := core.Connect(ctx, core.Options{
		Gateway:          opts.Gateway,
		RootCAs:          opts.RootCAs,
		TunnelServerName: opts.TunnelServerName,
		LoginMethod:      opts.LoginMethod,
		ChallengeHandler: opts.ChallengeHandler,
		ClientData:       clientData,
		SaveClientData: func(data []byte) error {
			return state.Save(opts.StateFile, data)
		},
	})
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
		endpoint, _ := systemproxy.ValidateEndpoint(opts.HTTPAddr)
		if err := proxy.Apply(proxyCtx, endpoint); err != nil {
			return fmt.Errorf("%w: %w", ErrSystemProxyApply, err)
		}
		if err := conn.Err(); err != nil {
			return err
		}
	}
	if ready != nil {
		ready()
	}
	if err := listeners.Serve(proxyCtx, conn.DialContext); err != nil {
		return err
	}
	return conn.Err()
}
