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
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/localproxy"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/state"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
	"github.com/Unique-Lab/hust-connect/internal/tun"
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
	TUN              *TUNConfig
}

// TUNConfig supplies an underlay and opens the packet device once the
// gateway routes are known. A nil config selects the desktop platform.
type TUNConfig struct {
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
	ErrSystemProxyPrepare = errors.New("could not prepare the system proxy")
	ErrSystemProxyApply   = errors.New("could not enable the system proxy")
	ErrSystemProxyRestore = errors.New("could not restore the system proxy")
)

type proxyRestoreError struct{ err error }

func (e *proxyRestoreError) Error() string   { return "restore system proxy: " + e.err.Error() }
func (e *proxyRestoreError) Unwrap() []error { return []error{ErrSystemProxyRestore, e.err} }

// Only desktop handlers participate. Embedded packet-device sessions have
// their own network owner and must not inspect the desktop proxy journal.
func checkDesktopProxy(ctx context.Context, opts Options, recoverProxy func(context.Context) error) (warning, fatal error) {
	login, desktop := opts.ChallengeHandler.(interface{ UsesSystemProxy() bool })
	if !desktop || opts.Mode == ModeSystemProxy {
		return nil, nil
	}
	if err := recoverProxy(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		issue := fmt.Errorf("%w (retry with --recover-system-proxy from the desktop): %w", systemproxy.ErrRecoveryBlocked, err)
		if login.UsesSystemProxy() {
			return nil, issue
		}
		return issue, nil
	}
	return nil, nil
}

// Run publishes the connected snapshot once on readiness, then whenever
// health changes. Calls to publish are serialized and finish before Run returns.
func Run(ctx context.Context, opts Options, publish func(Snapshot)) error {
	warning, err := checkDesktopProxy(ctx, opts, systemproxy.RecoverOnStartup)
	if err != nil {
		return err
	}
	if opts.Mode == ModeTUN {
		return runTUN(ctx, opts, warning, publish)
	}
	return runProxySession(ctx, opts, warning, publish,
		func(ctx context.Context) (proxyTransaction, error) { return systemproxy.Prepare(ctx) },
		func(ctx context.Context, options core.Options) (proxyConnection, error) {
			return core.Connect(ctx, options)
		})
}

type proxyTransaction interface {
	Check(context.Context) error
	Apply(context.Context, netip.AddrPort) error
	Rollback() error
	Close() error
}

type proxyConnection interface {
	Health() core.HealthSnapshot
	DialContext(context.Context, string, string) (net.Conn, error)
	Done() <-chan struct{}
	Err() error
	Close() error
}

func runProxySession(ctx context.Context, opts Options, warning error, publish func(Snapshot),
	prepare func(context.Context) (proxyTransaction, error),
	connect func(context.Context, core.Options) (proxyConnection, error),
) (runErr error) {
	status := Snapshot{Status: Connected, Mode: opts.Mode, EffectiveMode: ModeManual, ProxyIssue: warning}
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
			if errors.Is(err, systemproxy.ErrRecoveryBlocked) {
				return status.ProxyIssue
			}
			proxy = nil
		}
	} else if opts.Mode != "" && opts.Mode != ModeManual {
		return fmt.Errorf("unsupported connection mode: %q", opts.Mode)
	}
	// Stop can cancel login. After login the endpoints must remain available
	// until the system proxy is restored, including on partial setup failure.
	lifetime, cancelLifetime := context.WithCancel(context.WithoutCancel(ctx))
	var workers sync.WaitGroup
	var serveErr error
	var listeners *localproxy.Listeners
	var conn proxyConnection
	defer func() {
		if proxy != nil {
			if err := proxy.Close(); err != nil {
				runErr = errors.Join(runErr, &proxyRestoreError{err})
			}
		}
		cancelLifetime()
		workers.Wait()
		if serveErr != nil {
			runErr = errors.Join(runErr, serveErr)
		}
		if conn != nil {
			conn.Close()
		}
		if listeners != nil {
			listeners.Close()
		}
	}()

	connection, err := connectionOptions(ctx, opts)
	if err != nil {
		return err
	}
	listeners, err = localproxy.Listen(opts.SOCKSAddr, opts.HTTPAddr)
	if err != nil {
		return err
	}
	stopLogin := context.AfterFunc(ctx, cancelLifetime)
	connected, err := connect(lifetime, connection)
	stopLogin()
	if err != nil {
		return fmt.Errorf("connect to aTrust gateway: %w", err)
	}
	conn = connected
	if err := conn.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers.Go(func() { serveErr = listeners.Serve(lifetime, conn.DialContext); cancel() })
	workers.Go(func() {
		select {
		case <-conn.Done():
			cancel()
		case <-ctx.Done():
		}
	})
	if proxy != nil {
		proxy = status.applyProxy(ctx, proxy, endpoint)
		if err := conn.Err(); err != nil {
			return err
		}
	}
	if ctx.Err() == nil {
		publish(status)
		status.observeProxy(ctx, conn, proxy, publish)
	}
	return conn.Err()
}

// Keep ownership after a failed rollback so shutdown can retry while
// the local proxy is still serving. Otherwise release the lock now.
func (status *Snapshot) applyProxy(ctx context.Context, proxy proxyTransaction, endpoint netip.AddrPort) proxyTransaction {
	err := proxy.Apply(ctx, endpoint)
	if err == nil {
		status.EffectiveMode = ModeSystemProxy
		return proxy
	}
	status.ProxyIssue = fmt.Errorf("%w: %w", ErrSystemProxyApply, err)
	err = proxy.Rollback()
	if err == nil {
		err = proxy.Close()
		proxy = nil
	}
	if err != nil {
		status.ProxyIssue = errors.Join(status.ProxyIssue, &proxyRestoreError{err})
	}
	return proxy
}

func connectionOptions(ctx context.Context, opts Options) (core.Options, error) {
	clientData, save, err := state.LoadSession(ctx, opts.StateFile)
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
		SaveClientData:   save,
	}, nil
}

func runTUN(ctx context.Context, opts Options, warning error, publish func(Snapshot)) error {
	status := Snapshot{Status: Connected, Mode: ModeTUN, EffectiveMode: ModeTUN, ProxyIssue: warning}
	config := opts.TUN
	var desktop platform.Platform
	var domainDir string
	if config == nil {
		var err error
		desktop, err = platform.Prepare(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("%w: %w", platform.ErrDesktopTUN, err)
		}
		dir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("%w: %w", platform.ErrDesktopTUN, err)
		}
		domainDir = filepath.Join(dir, "hust-connect")
		config = &TUNConfig{UnderlayDialer: desktop.Dialer, PublicDNS: desktop.PublicDNS}
	} else if config.Open == nil {
		return errors.New("TUN mode requires a device opener")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if config.UnderlayDialer == nil || !config.PublicDNS.IsValid() {
		return errors.New("TUN mode requires a bypass dialer and public DNS")
	}
	connection, err := connectionOptions(ctx, opts)
	if err != nil {
		return err
	}
	connection.UnderlayDialer = config.UnderlayDialer
	connection.PublicDNS = config.PublicDNS
	conn, err := core.Connect(ctx, connection)
	if err != nil {
		if ctx.Err() != nil && IsOnlyCanceled(err) {
			return context.Canceled
		}
		return fmt.Errorf("connect to aTrust gateway: %w", err)
	}
	defer conn.Close()
	prefixes, domains := conn.TUNCapture()
	if opts.TUN != nil {
		device, network, err := config.Open(ctx, prefixes)
		if err != nil {
			if device != nil {
				return errors.Join(err, core.CloseTUNDevice(device))
			}
			return err
		}
		return conn.RunTUN(ctx, device, network, func() { publish(status) })
	}

	if err := desktop.Check(ctx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %w", platform.ErrDesktopTUN, err)
	}
	attachment, err := desktop.Open(ctx, prefixes, domains)
	if err != nil {
		return desktopOpenError(err)
	}
	ownedDevice := desktopPacketDevice{ReadWriteCloser: attachment.Packets, mtu: attachment.MTU}
	network := core.TUNOptions{DNS: attachment.DNS, DomainPrefix: attachment.DomainPrefix, DomainStateDir: domainDir}
	var full, writeFailed atomic.Bool
	network.OnDomainError = func(err error) {
		if errors.Is(err, tun.ErrDomainCapacity) {
			full.Store(true)
		} else {
			writeFailed.Store(true)
		}
	}
	return status.runMonitoredTUN(ctx, desktop.Check, func() Health {
		h := Health{HealthSnapshot: conn.Health()}
		h.DomainFull = full.Load()
		h.DomainWriteFailed = writeFailed.Load()
		return h
	}, publish, func(ctx context.Context, ready func()) error { return conn.RunTUN(ctx, ownedDevice, network, ready) })
}

func desktopOpenError(err error) error {
	if errors.Is(err, platform.ErrTUNCleanup) {
		return &core.TUNCloseError{Err: err}
	}
	if IsOnlyCanceled(err) || err == context.DeadlineExceeded {
		return err
	}
	return fmt.Errorf("%w: %w", platform.ErrDesktopTUN, err)
}

// A bound dialer cannot be retargeted safely. End this attachment and let
// the next explicit Connect rebuild policy, routes, DNS and the dialer.
func (status Snapshot) runMonitoredTUN(ctx context.Context, check func(context.Context) error,
	sample func() Health, publish func(Snapshot), run func(context.Context, func()) error,
) error {
	ctx, cancel := context.WithCancelCause(ctx)
	var monitor sync.WaitGroup
	defer monitor.Wait()
	defer cancel(nil)
	return run(ctx, func() {
		publish(status)
		monitor.Go(func() {
			status.observe(ctx, 10*time.Second, func(ctx context.Context) Health {
				if err := check(ctx); err != nil && ctx.Err() == nil {
					cancel(fmt.Errorf("%w: %w: %w", platform.ErrDesktopTUN, platform.ErrTUNUplink, err))
				}
				return sample()
			}, publish)
		})
	})
}

type desktopPacketDevice struct {
	io.ReadWriteCloser
	mtu uint32
}

func (d desktopPacketDevice) ReadPacket(p []byte) (int, error)  { return d.Read(p) }
func (d desktopPacketDevice) WritePacket(p []byte) (int, error) { return d.Write(p) }
func (d desktopPacketDevice) MTU() uint32                       { return d.mtu }
