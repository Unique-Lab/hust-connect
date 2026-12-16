// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestGatewayChain(t *testing.T) {
	issue := func(name string, parent *x509.Certificate, signer ed25519.PrivateKey, ca bool) (*x509.Certificate, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
			DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true,
			IssuingCertificateURL: []string{"http://new-ca.example/NewIssuer.crt"},
		}
		if parent == nil {
			parent, signer = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	root, rootKey := issue("root", nil, nil, true)
	issuer, key := issue("issuer", root, rootKey, true)
	const host = "vpn1.hust.edu.cn"
	leaf, _ := issue(host, issuer, key, false)
	other, _ := issue("other.example", issuer, key, false)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	t.Run("AIA outage and issuer rotation", func(t *testing.T) {
		next, nextKey := issue("issuer", root, rootKey, true)
		renewed, _ := issue(host, next, nextKey, false)
		var calls atomic.Int32
		var available atomic.Pointer[x509.Certificate]
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			if ca := available.Load(); ca != nil {
				w.Write(ca.Raw)
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()
		path := filepath.Join(t.TempDir(), "issuer.der")
		dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		check := func(label string, peer, response *x509.Certificate, wantOK bool, wantCalls int32) {
			t.Helper()
			available.Store(response)
			calls.Store(0)
			cfg := gatewayTLSConfig(t.Context(), host, roots, dial, path)
			for range 2 {
				err := cfg.VerifyConnection(tls.ConnectionState{ServerName: host, PeerCertificates: []*x509.Certificate{peer}})
				var unknown x509.UnknownAuthorityError
				if (err == nil) != wantOK || err != nil && !errors.As(err, &unknown) {
					t.Fatalf("%s: %v", label, err)
				}
			}
			if got := calls.Load(); got != wantCalls {
				t.Fatalf("%s: got %d downloads, want %d", label, got, wantCalls)
			}
		}
		check("403 without cache", leaf, nil, false, 1)
		check("first successful download", leaf, issuer, true, 1)
		check("offline cache", leaf, nil, true, 0)
		check("403 after rotation", renewed, nil, false, 1)
		check("old cache preserved", leaf, nil, true, 0)
		check("new issuer", renewed, next, true, 1)
		check("new offline cache", renewed, nil, true, 0)
	})
	for _, tt := range []struct {
		name   string
		roots  *x509.CertPool
		peers  []*x509.Certificate
		extra  []byte
		wantOK bool
	}{
		{"missing issuer", roots, []*x509.Certificate{leaf}, issuer.Raw, true},
		{"complete chain", roots, []*x509.Certificate{leaf, issuer}, nil, true},
		{"wrong hostname", roots, []*x509.Certificate{other}, issuer.Raw, false},
		{"untrusted root", x509.NewCertPool(), []*x509.Certificate{leaf}, issuer.Raw, false},
		{"wrong issuer", roots, []*x509.Certificate{leaf}, root.Raw, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/NewIssuer.crt" || r.Host != "new-ca.example" {
					t.Error("unexpected issuer request")
				}
				w.Write(tt.extra)
			}))
			defer srv.Close()
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "new-ca.example:80" {
					return nil, errors.New("unexpected address")
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			path := filepath.Join(t.TempDir(), "issuer.der")
			if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				cfg := gatewayTLSConfig(t.Context(), host, tt.roots, dial, path)
				for range 2 {
					err := cfg.VerifyConnection(tls.ConnectionState{ServerName: host, PeerCertificates: tt.peers})
					var failure *tls.CertificateVerificationError
					if (err == nil) != tt.wantOK || err != nil && !errors.As(err, &failure) {
						t.Fatalf("verification: %v", err)
					}
				}
			}
			if !tt.wantOK {
				b, err := os.ReadFile(path)
				if err != nil || string(b) != "corrupt" {
					t.Fatal("cached unverified certificate")
				}
			}
			if tt.wantOK && len(tt.peers) == 1 && calls.Load() != 1 {
				t.Fatal("issuer not cached")
			}
			if (len(tt.peers) > 1 || tt.peers[0] == other) && calls.Load() != 0 {
				t.Fatal("unnecessary issuer request")
			}
		})
	}
	if gatewayTLSConfig(t.Context(), "other.example", roots, nil, "").InsecureSkipVerify {
		t.Fatal("changed TLS verification for unrelated host")
	}
}

func TestGatewayIssuerRestrictions(t *testing.T) {
	for _, addr := range []string{"http://127.0.0.1/a.crt", "http://crt.crlocsp.cn@localhost/a.crt", "http://crt.crlocsp.cn:8080/a.crt", "http://crt.crlocsp.cn/path/a.crt", "http://crt.crlocsp.cn/a.crt?next=b"} {
		if issuerURL.MatchString(addr) {
			t.Errorf("allowed %s", addr)
		}
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "http://crt.crlocsp.cn/other.crt", http.StatusFound)
	}))
	defer srv.Close()
	leaf := &x509.Certificate{IssuingCertificateURL: []string{"http://crt.crlocsp.cn/issuer.crt"}}
	fetchGatewayIssuer(t.Context(), leaf, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	})
	if calls.Load() != 1 {
		t.Fatal("issuer request followed redirect")
	}
}

func TestIssuerDestination(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.2", "100.64.1.2", "169.254.169.254", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002::1"} {
		if publicIssuerAddress(netip.MustParseAddr(ip).Unmap()) {
			t.Errorf("accepted %s", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIssuerAddress(netip.MustParseAddr(ip)) {
			t.Errorf("rejected %s", ip)
		}
	}
}
