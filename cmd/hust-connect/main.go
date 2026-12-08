// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/state"
)

var version = "dev"

type options struct {
	gateway          string
	caFile           string
	tunnelServerName string
	domain           string
	stateFile        string
	loginMode        string
	loginWait        time.Duration
	socksAddr        string
	httpAddr         string
	showVersion      bool
	mode             string
	recoverProxy     bool
}

func parseOptions(args []string, output io.Writer) (options, error) {
	var cfg options
	flags := flag.NewFlagSet("hust-connect", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&cfg.gateway, "gateway", controller.DefaultGateway, "aTrust gateway host:port")
	flags.StringVar(&cfg.caFile, "ca-file", "", "PEM file containing additional trusted gateway and tunnel CAs")
	flags.StringVar(&cfg.tunnelServerName, "tunnel-server-name", "", "enable tunnel TLS verification against this certificate name")
	flags.StringVar(&cfg.domain, "auth-domain", "", "authentication domain (default customOAuth39725 with gateway discovery)")
	flags.StringVar(&cfg.stateFile, "state-file", "", "session JSON path (default in the per-user state directory)")
	flags.StringVar(&cfg.loginMode, "login", "auto", "login mode: auto, browser, or qr")
	flags.DurationVar(&cfg.loginWait, "login-timeout", 5*time.Minute, "time allowed to complete authentication")
	flags.StringVar(&cfg.socksAddr, "socks-bind", controller.DefaultSOCKSAddr, "SOCKS5 TCP listen address")
	flags.StringVar(&cfg.httpAddr, "http-bind", controller.DefaultHTTPAddr, "HTTP proxy listen address")
	flags.BoolVar(&cfg.showVersion, "version", false, "print version")
	modes := "manual or system-proxy"
	if controller.DesktopTUNAvailable {
		modes = "manual, system-proxy, or tun"
	}
	flags.StringVar(&cfg.mode, "mode", string(controller.ModeManual), "connection mode: "+modes)
	flags.BoolVar(&cfg.recoverProxy, "recover-system-proxy", false, "restore settings left by an interrupted system proxy session and exit")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 {
		return options{}, errors.New("unexpected positional arguments")
	}
	if cfg.showVersion || cfg.recoverProxy {
		return cfg, nil
	}
	switch controller.Mode(cfg.mode) {
	case controller.ModeManual, controller.ModeSystemProxy:
	case controller.ModeTUN:
		if !controller.DesktopTUNAvailable {
			return options{}, errors.New("--mode tun requires Linux")
		}
	default:
		return options{}, fmt.Errorf("--mode must be %s", modes)
	}
	host, port, err := net.SplitHostPort(cfg.gateway)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 {
		return options{}, errors.New("--gateway must be a host and numeric port, for example vpn1.hust.edu.cn:443")
	}
	if cfg.mode != string(controller.ModeTUN) && (cfg.socksAddr == "" || cfg.httpAddr == "") {
		return options{}, errors.New("proxy listen addresses must be nonempty")
	}
	if cfg.stateFile == "" {
		cfg.stateFile, err = state.DefaultPath()
		if err != nil {
			return options{}, fmt.Errorf("find default state directory: %w", err)
		}
	}
	return cfg, nil
}

func loadRootCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil // Use the system roots.
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s contains no PEM certificates", path)
	}
	return roots, nil
}

func run(ctx context.Context, cfg options) error {
	roots, err := loadRootCAs(cfg.caFile)
	if err != nil {
		return fmt.Errorf("load trusted CAs: %w", err)
	}
	handler, err := hustauth.NewHandler(cfg.loginMode, cfg.loginWait, os.Stderr)
	if err != nil {
		return err
	}
	return controller.RunWithStatus(ctx, controller.Options{
		Mode:             controller.Mode(cfg.mode),
		Gateway:          cfg.gateway,
		RootCAs:          roots,
		TunnelServerName: cfg.tunnelServerName,
		StateFile:        cfg.stateFile,
		SOCKSAddr:        cfg.socksAddr,
		HTTPAddr:         cfg.httpAddr,
		LoginMethod:      hustauth.LoginMethod(cfg.domain),
		ChallengeHandler: handler,
	}, func(status controller.SessionStatus) {
		switch {
		case errors.Is(status.ProxyIssue, controller.ErrSystemProxyRestore):
			log.Printf("system proxy setup failed and cleanup is pending; local proxy is still available")
		case errors.Is(status.ProxyIssue, controller.ErrSystemProxyApply):
			log.Printf("could not enable the system proxy; effective mode: %s", status.EffectiveMode)
		case errors.Is(status.ProxyIssue, controller.ErrSystemProxyPrepare):
			log.Printf("could not prepare the system proxy; effective mode: %s", status.EffectiveMode)
		}
	})
}

// isOnlyCanceled preserves cleanup errors joined with a normal interrupt.
func isOnlyCanceled(err error) bool {
	if err == context.Canceled {
		return true
	}
	switch err := err.(type) {
	case interface{ Unwrap() []error }:
		causes := err.Unwrap()
		if len(causes) == 0 {
			return false
		}
		for _, cause := range causes {
			if !isOnlyCanceled(cause) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return isOnlyCanceled(err.Unwrap())
	default:
		return errors.Is(err, context.Canceled)
	}
}

func main() {
	cfg, err := parseOptions(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Print(err)
		os.Exit(2)
	}
	if cfg.showVersion {
		fmt.Printf("hust-connect %s\n", version)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if cfg.recoverProxy {
		err = controller.RecoverSystemProxy(ctx)
	} else {
		err = run(ctx, cfg)
	}
	stop()
	if err != nil && !isOnlyCanceled(err) {
		log.Print(err)
		os.Exit(1)
	}
}
