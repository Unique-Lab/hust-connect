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
	stdlog "log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
	"github.com/Unique-Lab/hust-connect/internal/log"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/state"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
	"github.com/Unique-Lab/hust-connect/internal/version"
)

type options struct {
	controller.Options
	caFile       string
	domain       string
	loginMode    string
	loginWait    time.Duration
	showVersion  bool
	recoverProxy bool
	allowLAN     bool
	preflight    bool
	diagnostics  bool
}

func parseOptions(args []string, output io.Writer) (options, error) {
	var cfg options
	flags := flag.NewFlagSet("hust-connect", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&cfg.Gateway, "gateway", controller.DefaultGateway, "aTrust gateway host:port")
	flags.StringVar(&cfg.caFile, "ca-file", "", "PEM file containing additional trusted gateway and tunnel CAs")
	flags.StringVar(&cfg.TunnelServerName, "tunnel-server-name", "", "enable tunnel TLS verification against this certificate name")
	flags.StringVar(&cfg.domain, "auth-domain", "", "authentication domain (default customOAuth39725 with gateway discovery)")
	flags.StringVar(&cfg.StateFile, "state-file", "", "session JSON path (default in the per-user state directory)")
	flags.StringVar(&cfg.loginMode, "login", "auto", "login mode: auto, browser, or qr")
	flags.DurationVar(&cfg.loginWait, "login-timeout", 5*time.Minute, "time allowed to complete authentication")
	flags.StringVar(&cfg.SOCKSAddr, "socks-bind", controller.DefaultSOCKSAddr, "SOCKS5 TCP listen address")
	flags.StringVar(&cfg.HTTPAddr, "http-bind", controller.DefaultHTTPAddr, "HTTP proxy listen address")
	flags.BoolVar(&cfg.allowLAN, "allow-lan", false, "allow unauthenticated manual proxies on non-loopback addresses")
	flags.BoolVar(&cfg.diagnostics, "diagnostics", false, "write a shareable connection summary to stdout (keep stderr private)")
	flags.BoolVar(&cfg.preflight, "check-tun", false, "check desktop TUN prerequisites without connecting")
	flags.BoolVar(&cfg.showVersion, "version", false, "print version")
	modes := "manual or system-proxy"
	if platform.Supported {
		modes = "manual, system-proxy, or tun"
	}
	mode := flags.String("mode", string(controller.ModeManual), "connection mode: "+modes)
	flags.BoolVar(&cfg.recoverProxy, "recover-system-proxy", false, "restore settings left by an interrupted system proxy session and exit")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	cfg.Mode = controller.Mode(*mode)
	if flags.NArg() != 0 {
		return options{}, errors.New("unexpected positional arguments")
	}
	if cfg.showVersion || cfg.recoverProxy || cfg.preflight {
		return cfg, nil
	}
	switch cfg.Mode {
	case controller.ModeManual, controller.ModeSystemProxy:
	case controller.ModeTUN:
		if !platform.Supported {
			return options{}, errors.New("--mode tun requires Linux or Windows")
		}
	default:
		return options{}, fmt.Errorf("--mode must be %s", modes)
	}
	host, port, err := net.SplitHostPort(cfg.Gateway)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || portNumber == 0 {
		return options{}, errors.New("--gateway must be a host and numeric port, for example vpn1.hust.edu.cn:443")
	}
	if cfg.Mode != controller.ModeTUN && (cfg.SOCKSAddr == "" || cfg.HTTPAddr == "") {
		return options{}, errors.New("proxy listen addresses must be nonempty")
	}
	if cfg.Mode == controller.ModeManual {
		for _, addr := range []*string{&cfg.SOCKSAddr, &cfg.HTTPAddr} {
			host, port, err := net.SplitHostPort(*addr)
			if err != nil {
				return options{}, errors.New("invalid proxy listen address")
			}
			if host == "localhost" {
				*addr = net.JoinHostPort("127.0.0.1", port)
				continue
			}
			if !net.ParseIP(host).IsLoopback() && !cfg.allowLAN {
				return options{}, errors.New("non-loopback HTTP and SOCKS5 proxies have no authentication. Use --allow-lan to enable sharing explicitly")
			}
		}
	}
	if cfg.StateFile == "" {
		cfg.StateFile, err = state.DefaultPath()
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

// Never interpolate an underlying platform or authentication error here.
func diagnosticResult(err error) string {
	var cleanup *core.TUNCloseError
	switch {
	case errors.Is(err, controller.ErrSystemProxyRestore):
		return "proxy-restore-failed"
	case errors.As(err, &cleanup):
		return "tun-cleanup-failed"
	case errors.Is(err, systemproxy.ErrRecoveryBlocked):
		return "proxy-recovery-blocked"
	case errors.Is(err, platform.ErrTUNUplink):
		return "uplink-changed"
	case controller.IsOnlyCanceled(err):
		return "stopped"
	case err != nil:
		return "failed"
	default:
		return "ok"
	}
}

func diagnosticTime(t time.Time) string {
	if t.IsZero() {
		return "none"
	}
	return log.Timestamp(t)
}

func writeMetrics(diag *stdlog.Logger, h core.HealthSnapshot) {
	diag.Printf("tracked_flows=%d dns_cache_hits=%d dns_cache_misses=%d refreshes=%d last_session_refresh=%s last_node_refresh=%s",
		h.TrackedFlows, h.DNSCacheHits, h.DNSCacheMisses, h.Refreshes,
		diagnosticTime(h.LastSessionRefresh), diagnosticTime(h.LastNodeRefresh))
}

func run(ctx context.Context, cfg options) (result error) {
	diag := log.New(io.Discard, log.Info, "diagnostics")
	if cfg.diagnostics {
		diag = log.New(os.Stdout, log.Info, "diagnostics")
		cfg.OnDiagnostics = func(d controller.Diagnostics) {
			if d.Stage != "stopped" {
				diag.Printf("stage=%s", d.Stage)
				return
			}
			at := d.FailedAt
			if at == "" {
				at = "none"
			}
			diag.Printf("stage=stopped reason=%s online_ms=%d failed_at=%s", d.Reason, d.Online().Milliseconds(), at)
			writeMetrics(diag, d.Metrics)
		}
		diag.Printf("version=%s platform=%s mode=%s verify_node=%t", version.String(), runtime.GOOS, cfg.Mode, cfg.caFile != "" || cfg.TunnelServerName != "")
		defer func() { diag.Printf("result=%s", diagnosticResult(result)) }()
	}
	if cfg.allowLAN && cfg.Mode == controller.ModeManual {
		log.Warnf("cli", "LAN sharing enabled. HTTP and SOCKS5 clients do not need credentials.")
	}
	var err error
	cfg.RootCAs, err = loadRootCAs(cfg.caFile)
	if err != nil {
		return fmt.Errorf("load trusted CAs: %w", err)
	}
	cfg.ChallengeHandler, err = hustauth.NewHandler(cfg.loginMode, cfg.loginWait, os.Stderr)
	if err != nil {
		return err
	}
	var ready bool
	var warning string
	cfg.LoginMethod = caslogin.LoginMethod(cfg.domain)
	err = controller.Run(ctx, cfg.Options, func(status controller.Snapshot) {
		if !ready {
			ready = true
			diag.Printf("ready=%s proxy=%s", status.EffectiveMode, diagnosticResult(status.ProxyIssue))
			if message := controller.ProxyWarning(status.ProxyIssue); message != "" {
				log.Warnf("cli", "%s Effective mode: %s", message, status.EffectiveMode)
			}
			return
		}
		h := status.Health
		next := h.Warning()
		if next != warning {
			if next == "" {
				log.Infof("cli", "Network checks recovered")
			} else {
				log.Warnf("cli", "%v", next)
			}
			warning = next
		}
		if cfg.diagnostics {
			writeMetrics(diag, h.HealthSnapshot)
		}
		diag.Printf("refreshes=%d refresh_failed=%t dns_failed=%t proxy_changed=%t pool_full=%t store_failed=%t gateway_check_failed=%t", h.Refreshes, h.RefreshFailed, h.DNSFailed, h.ProxyChanged, h.DomainFull, h.DomainWriteFailed, h.GatewayCheckFailed)
	})
	if errors.Is(err, atrust.ErrInvalidClientData) {
		return fmt.Errorf("%w (or use --state-file with a new path)", err)
	}
	return err
}

func tuneRuntime() {
	// Cap default GOMAXPROCS on many-core desktops: this client is I/O-bound,
	// and extra Ps inflate OS threads, stacks, and runtime metadata RSS.
	if _, ok := os.LookupEnv("GOMAXPROCS"); !ok && runtime.GOMAXPROCS(0) > 4 {
		runtime.GOMAXPROCS(4)
	}
	if _, ok := os.LookupEnv("GOMEMLIMIT"); !ok {
		debug.SetMemoryLimit(24 << 20)
	}
}

func main() {
	tuneRuntime()
	cfg, err := parseOptions(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Errorf("cli", "%v", err)
		os.Exit(2)
	}
	if cfg.showVersion {
		fmt.Printf("hust-connect %s\n", version.String())
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if cfg.preflight {
		err = platform.Preflight(ctx)
		if err == nil {
			fmt.Println("TUN prerequisites available. Authorization and campus routes are checked when connecting.")
		}
	} else if cfg.recoverProxy {
		err = systemproxy.Recover(ctx)
		if cfg.diagnostics {
			log.New(os.Stdout, log.Info, "diagnostics").Printf("proxy_recovery=%s", diagnosticResult(err))
		}
	} else {
		err = run(ctx, cfg)
	}
	stop()
	if err != nil && !controller.IsOnlyCanceled(err) {
		log.Errorf("cli", "%v", err)
		os.Exit(1)
	}
}
