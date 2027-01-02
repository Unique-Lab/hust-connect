// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package relay

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

func loopbackPair(tb testing.TB) (client, server net.Conn) {
	tb.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		var err error
		server, err = ln.Accept()
		errCh <- err
	}()
	client, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		tb.Fatalf("dial: %v", err)
	}
	if err := <-errCh; err != nil {
		client.Close()
		tb.Fatalf("accept: %v", err)
	}
	return client, server
}

func makeLoopbackTLSConfig(tb testing.TB) (*tls.Config, *tls.Config) {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatalf("parse cert: %v", err)
	}
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}}, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
}

func tlsLoopbackPair(tb testing.TB, srvCfg, cliCfg *tls.Config) (client, server net.Conn) {
	tb.Helper()
	rawC, rawS := loopbackPair(tb)
	srv := tls.Server(rawS, srvCfg)
	cli := tls.Client(rawC, cliCfg)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		srv.Close()
		cli.Close()
		tb.Fatalf("client TLS handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		srv.Close()
		cli.Close()
		tb.Fatalf("server TLS handshake: %v", err)
	}
	return cli, srv
}

func BenchmarkRelaySetupTeardown(b *testing.B) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	b.ReportAllocs()
	for b.Loop() {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			b.Fatal(err)
		}
		u, err := net.Dial("tcp4", addr)
		if err != nil {
			c.Close()
			b.Fatal(err)
		}
		TCP(c, u, c)
		c.Close()
		u.Close()
	}
}

func BenchmarkRelayForward(b *testing.B) {
	const chunkSize = 64 << 10
	payload := bytes.Repeat([]byte("a"), chunkSize)
	srvTLS, cliTLS := makeLoopbackTLSConfig(b)

	runPair := func(b *testing.B, name string, makeConns func(b *testing.B) (clientPeer, client, upstream, upstreamPeer net.Conn, clientReader io.Reader)) {
		b.Run(name, func(b *testing.B) {
			clientPeer, client, upstream, upstreamPeer, clientReader := makeConns(b)
			defer clientPeer.Close()
			defer client.Close()
			defer upstream.Close()
			defer upstreamPeer.Close()

			var relayDone sync.WaitGroup
			relayDone.Go(func() {
				TCP(client, upstream, clientReader)
			})

			buf1 := make([]byte, chunkSize)
			buf2 := make([]byte, chunkSize)

			b.SetBytes(2 * chunkSize)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				var wg sync.WaitGroup
				wg.Go(func() {
					if _, err := clientPeer.Write(payload); err != nil {
						b.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := upstreamPeer.Write(payload); err != nil {
						b.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := io.ReadFull(upstreamPeer, buf1); err != nil {
						b.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := io.ReadFull(clientPeer, buf2); err != nil {
						b.Error(err)
					}
				})
				wg.Wait()
			}
			b.StopTimer()
			clientPeer.Close()
			upstreamPeer.Close()
			relayDone.Wait()
		})
	}

	runPair(b, "PlainTCP", func(b *testing.B) (net.Conn, net.Conn, net.Conn, net.Conn, io.Reader) {
		clientPeer, client := loopbackPair(b)
		upstream, upstreamPeer := loopbackPair(b)
		return clientPeer, client, upstream, upstreamPeer, client
	})

	runPair(b, "TLSUpstream", func(b *testing.B) (net.Conn, net.Conn, net.Conn, net.Conn, io.Reader) {
		clientPeer, client := loopbackPair(b)
		upstream, upstreamPeer := tlsLoopbackPair(b, srvTLS, cliTLS)
		return clientPeer, client, upstream, upstreamPeer, client
	})

	runPair(b, "BufferedClientReader", func(b *testing.B) (net.Conn, net.Conn, net.Conn, net.Conn, io.Reader) {
		clientPeer, client := loopbackPair(b)
		upstream, upstreamPeer := loopbackPair(b)
		return clientPeer, client, upstream, upstreamPeer, bufio.NewReaderSize(client, 4096)
	})
}

func BenchmarkRelayTLSBufferSizes(b *testing.B) {
	const chunkSize = 64 << 10
	payload := bytes.Repeat([]byte("a"), chunkSize)
	srvTLS, cliTLS := makeLoopbackTLSConfig(b)

	for _, bufSize := range []int{0, 16 << 10, 32 << 10, 64 << 10} {
		name := "default_io_Copy"
		if bufSize > 0 {
			name = "buf_" + map[int]string{16 << 10: "16KiB", 32 << 10: "32KiB", 64 << 10: "64KiB"}[bufSize]
		}
		b.Run(name, func(b *testing.B) {
			clientPeer, client := loopbackPair(b)
			upstream, upstreamPeer := tlsLoopbackPair(b, srvTLS, cliTLS)
			defer clientPeer.Close()
			defer client.Close()
			defer upstream.Close()
			defer upstreamPeer.Close()

			var relayDone sync.WaitGroup
			relayDone.Go(func() {
				if bufSize == 0 {
					TCP(client, upstream, client)
					return
				}
				copyDir := func(dst net.Conn, src io.Reader) {
					buf := make([]byte, bufSize)
					if _, err := io.CopyBuffer(dst, src, buf); err == nil && closeWrite(dst) == nil {
						return
					}
					_ = client.Close()
					_ = upstream.Close()
				}
				var wg sync.WaitGroup
				wg.Go(func() { copyDir(upstream, client) })
				copyDir(client, upstream)
				wg.Wait()
			})

			buf1 := make([]byte, chunkSize)
			buf2 := make([]byte, chunkSize)
			b.SetBytes(2 * chunkSize)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				var wg sync.WaitGroup
				wg.Go(func() {
					if _, err := clientPeer.Write(payload); err != nil {
						b.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := upstreamPeer.Write(payload); err != nil {
						b.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := io.ReadFull(upstreamPeer, buf1); err != nil {
						b.Error(err)
					}
				})
				wg.Go(func() {
					if _, err := io.ReadFull(clientPeer, buf2); err != nil {
						b.Error(err)
					}
				})
				wg.Wait()
			}
			b.StopTimer()
			clientPeer.Close()
			upstreamPeer.Close()
			relayDone.Wait()
		})
	}
}
