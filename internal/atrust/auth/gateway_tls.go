// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/state"
)

func gatewayTLSConfig(ctx context.Context, server string, roots *x509.CertPool, dial func(context.Context, string, string) (net.Conn, error), cachePath string) *tls.Config {
	cfg := &tls.Config{RootCAs: roots}
	const host = "vpn1.hust.edu.cn"
	if server != host && server != host+":443" {
		return cfg
	}

	// crypto/tls has no intermediate pool. Perform the same server-auth
	// verification here, keeping the extra certificate out of RootCAs.
	var mu sync.Mutex
	var cached *x509.Certificate
	var attempted bool // Avoid repeated downloads after a failed request in this session.
	if cachePath != "" {
		if der, err := state.Load(cachePath); err == nil && len(der) > 0 {
			cached, _ = x509.ParseCertificate(der)
		}
	}
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.ServerName != host || len(cs.PeerCertificates) == 0 {
			return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: errors.New("unexpected gateway TLS peer")}
		}
		pool := x509.NewCertPool()
		for _, cert := range cs.PeerCertificates[1:] {
			pool.AddCert(cert)
		}
		mu.Lock()
		defer mu.Unlock()
		if cached != nil && time.Now().Before(cached.NotAfter) {
			pool.AddCert(cached)
		}
		leaf := cs.PeerCertificates[0]
		opts := x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: pool}
		_, err := leaf.Verify(opts)
		var unknown x509.UnknownAuthorityError
		if !attempted && errors.As(err, &unknown) {
			attempted = true
			if issuer := fetchGatewayIssuer(ctx, leaf, dial); issuer != nil {
				pool.AddCert(issuer)
				_, err = leaf.Verify(opts)
				if err == nil {
					cached = issuer
					attempted = false
					if cachePath != "" {
						// A cache write failure must not invalidate an authenticated connection.
						_ = state.Save(cachePath, issuer.Raw)
					}
				}
			}
		}
		if err != nil {
			return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
		}
		return nil
	}
	return cfg
}

// Only fetch simple certificate paths on the default HTTP(S) ports.
var issuerURL = regexp.MustCompile(`^https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z][a-zA-Z0-9-]*/[A-Za-z0-9_.-]+\.(?i:crt|cer|der)$`)

// AIA comes from an unauthenticated peer. Resolve through the underlay
// once and dial the checked numeric address, preserving HTTP Host and TLS SNI.
func issuerDialer(underlay underlayDialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		d, ok := underlay.(*net.Dialer)
		if !ok {
			return nil, errors.New("issuer lookup requires an underlay resolver")
		}
		resolver := d.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		ips, err := resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !publicIssuerAddress(ip) {
				continue
			}
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, errors.New("no reachable public issuer address")
	}
}

var specialIssuerRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func publicIssuerAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	} // Only 2000::/3.
	for _, prefix := range specialIssuerRanges {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func fetchGatewayIssuer(ctx context.Context, leaf *x509.Certificate, dial func(context.Context, string, string) (net.Conn, error)) *x509.Certificate {
	for _, addr := range leaf.IssuingCertificateURL {
		if !issuerURL.MatchString(addr) {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
		if err != nil {
			return nil
		}
		client := http.Client{
			Transport:     &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10},
			Timeout:       5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		const limit = 64 << 10
		if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
			return nil
		}
		der, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil || len(der) > limit {
			return nil
		}
		issuer, err := x509.ParseCertificate(der)
		if err != nil || !issuer.IsCA || leaf.CheckSignatureFrom(issuer) != nil {
			return nil
		}
		return issuer
	}
	return nil
}
