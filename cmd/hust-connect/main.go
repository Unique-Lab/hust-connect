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

	"github.com/HIkaede/hust-connect/internal/core"
	"github.com/HIkaede/hust-connect/internal/hustauth"
	"github.com/HIkaede/hust-connect/internal/localproxy"
	"github.com/HIkaede/hust-connect/internal/state"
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
}

func parseOptions(args []string, output io.Writer) (options, error) {
	var cfg options
	flags := flag.NewFlagSet("hust-connect", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&cfg.gateway, "gateway", "vpn1.hust.edu.cn:443", "aTrust gateway host:port")
	flags.StringVar(&cfg.caFile, "ca-file", "", "PEM file containing additional trusted gateway and tunnel CAs")
	flags.StringVar(&cfg.tunnelServerName, "tunnel-server-name", "", "certificate identity for tunnel nodes (default advertised node hostname or IP)")
	flags.StringVar(&cfg.domain, "auth-domain", "", "authentication domain (default customOAuth39725 with gateway discovery)")
	flags.StringVar(&cfg.stateFile, "state-file", "", "session JSON path (default under XDG_STATE_HOME)")
	flags.StringVar(&cfg.loginMode, "login", "auto", "login mode: auto, browser, or qr")
	flags.DurationVar(&cfg.loginWait, "login-timeout", 5*time.Minute, "time allowed to complete authentication")
	flags.StringVar(&cfg.socksAddr, "socks-bind", "127.0.0.1:1080", "SOCKS5 TCP listen address")
	flags.StringVar(&cfg.httpAddr, "http-bind", "127.0.0.1:1081", "HTTP proxy listen address")
	flags.BoolVar(&cfg.showVersion, "version", false, "print version")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 {
		return options{}, errors.New("unexpected positional arguments")
	}
	if cfg.showVersion {
		return cfg, nil
	}
	host, port, err := net.SplitHostPort(cfg.gateway)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 {
		return options{}, errors.New("--gateway must be a host and numeric port, for example vpn1.hust.edu.cn:443")
	}
	if cfg.socksAddr == "" || cfg.httpAddr == "" {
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
	clientData, err := state.Load(cfg.stateFile)
	if err != nil {
		return fmt.Errorf("load session state: %w", err)
	}
	listeners, err := localproxy.Listen(cfg.socksAddr, cfg.httpAddr)
	if err != nil {
		return err
	}
	defer listeners.Close()

	conn, err := core.Connect(ctx, core.Options{
		Gateway:          cfg.gateway,
		RootCAs:          roots,
		TunnelServerName: cfg.tunnelServerName,
		LoginMethod:      hustauth.LoginMethod(cfg.domain),
		ChallengeHandler: handler,
		ClientData:       clientData,
		SaveClientData: func(data []byte) error {
			return state.Save(cfg.stateFile, data)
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
	if err := listeners.Serve(proxyCtx, conn.DialContext); err != nil {
		return err
	}
	return conn.Err()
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
	err = run(ctx, cfg)
	stop()
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Print(err)
		os.Exit(1)
	}
}
