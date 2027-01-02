//go:build linux && memprobe

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/dnsutil"
	"github.com/Unique-Lab/hust-connect/internal/relay"
	"github.com/Unique-Lab/hust-connect/internal/tun"
	"golang.org/x/net/dns/dnsmessage"
)

type procMemSample struct {
	label        string
	pssKB        int64
	rssKB        int64
	privDirtyKB  int64
	vmHWMKB      int64
	vmRSSKB      int64
	vmDataKB     int64
	threads      int64
	fds          int
	heapLive     uint64
	stackBytes   uint64
	totalAlloc   uint64
	gcCycles     uint64
	gcPauseTotal float64
	goroutines   int
}

func readProcKB(path, key string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, key) {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, key))
		if len(fields) == 0 {
			return -1
		}
		v, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return -1
		}
		return v
	}
	return -1
}

func countFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func takeMemSample(label string) procMemSample {
	s := procMemSample{
		label:       label,
		pssKB:       readProcKB("/proc/self/smaps_rollup", "Pss:"),
		rssKB:       readProcKB("/proc/self/smaps_rollup", "Rss:"),
		privDirtyKB: readProcKB("/proc/self/smaps_rollup", "Private_Dirty:"),
		vmHWMKB:     readProcKB("/proc/self/status", "VmHWM:"),
		vmRSSKB:     readProcKB("/proc/self/status", "VmRSS:"),
		vmDataKB:    readProcKB("/proc/self/status", "VmData:"),
		threads:     readProcKB("/proc/self/status", "Threads:"),
		fds:         countFDs(),
		goroutines:  runtime.NumGoroutine(),
	}
	m := []metrics.Sample{
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/gc/heap/allocs:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
		{Name: "/gc/pauses:seconds"},
	}
	metrics.Read(m)
	s.heapLive = m[0].Value.Uint64()
	s.stackBytes = m[1].Value.Uint64()
	s.totalAlloc = m[2].Value.Uint64()
	s.gcCycles = m[3].Value.Uint64()
	if h := m[4].Value.Float64Histogram(); h != nil {
		for i, c := range h.Counts {
			if c == 0 || i >= len(h.Buckets) {
				continue
			}
			s.gcPauseTotal += float64(c) * h.Buckets[i]
		}
	}
	return s
}

func (s procMemSample) String() string {
	return fmt.Sprintf(
		"%-24s | PSS=%5d KiB | RSS=%5d KiB | PrivD=%5d KiB | HWM=%5d KiB | HeapLive=%6.1f KiB | Stacks=%5.1f KiB | Allocs=%7.2f MiB | GC=%3d | G=%4d | Thr=%2d | FD=%3d",
		s.label, s.pssKB, s.rssKB, s.privDirtyKB, s.vmHWMKB,
		float64(s.heapLive)/1024, float64(s.stackBytes)/1024, float64(s.totalAlloc)/(1024*1024),
		s.gcCycles, s.goroutines, s.threads, s.fds,
	)
}

type noopLoopVPN struct{}

func (noopLoopVPN) DialTCP(context.Context, netip.AddrPort, atrust.TCPRoute) (net.Conn, error) {
	return nil, nil
}
func (noopLoopVPN) QueryDNS(context.Context, netip.Addr, atrust.L3Route, []byte) ([]byte, error) {
	return nil, nil
}

func loopbackRelayPair(t *testing.T) (clientPeer, upstreamPeer net.Conn, wait func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acceptOne := func() net.Conn {
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var client, upstream net.Conn
	var wg sync.WaitGroup
	wg.Go(func() { client = acceptOne() })
	clientPeer, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()

	wg.Go(func() { upstreamPeer = acceptOne() })
	upstream, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()

	var relayDone sync.WaitGroup
	relayDone.Go(func() {
		defer client.Close()
		defer upstream.Close()
		relay.TCP(client, upstream, client)
	})
	return clientPeer, upstreamPeer, func() {
		clientPeer.Close()
		upstreamPeer.Close()
		relayDone.Wait()
	}
}

// TestLinuxMemBaseline collects Linux process memory (PSS/RSS/HWM/FD) and
// runtime/metrics across idle, scaled TCP relay connections (idle & active),
// DNS cache workloads, and disconnect/reconnect cycles.
func TestLinuxMemBaseline(t *testing.T) {
	t.Logf("PID=%d Go=%s GOMAXPROCS=%d", os.Getpid(), runtime.Version(), runtime.GOMAXPROCS(0))
	logSample := func(label string) procMemSample {
		s := takeMemSample(label)
		t.Log(s.String())
		return s
	}

	logSample("00_cold_start")
	runtime.GC()
	logSample("00_cold_start_gc")

	// 1. Scale idle TCP relay connections: 1, 10, 50, 100.
	type pair struct {
		c, u net.Conn
		wait func()
	}
	for _, n := range []int{1, 10, 50, 100} {
		pairs := make([]pair, 0, n)
		for range n {
			c, u, wait := loopbackRelayPair(t)
			pairs = append(pairs, pair{c, u, wait})
		}
		time.Sleep(300 * time.Millisecond)
		logSample(fmt.Sprintf("idle_tcp_%03d", n))

		// Active bidirectional transfer: 64 KiB each way per connection.
		payload := make([]byte, 64<<10)
		var wg sync.WaitGroup
		for _, p := range pairs {
			wg.Go(func() {
				var dw sync.WaitGroup
				dw.Go(func() { _, _ = p.c.Write(payload) })
				dw.Go(func() { _, _ = p.u.Write(payload) })
				dw.Go(func() { _, _ = io.CopyN(io.Discard, p.u, int64(len(payload))) })
				dw.Go(func() { _, _ = io.CopyN(io.Discard, p.c, int64(len(payload))) })
				dw.Wait()
			})
		}
		wg.Wait()
		logSample(fmt.Sprintf("active_tcp_%03d", n))

		for _, p := range pairs {
			p.wait()
		}
		pairs = nil
		time.Sleep(300 * time.Millisecond)
		logSample(fmt.Sprintf("closed_tcp_%03d", n))
	}

	// 2. DNS cache workload: hot, cold unique hosts, same-name burst.
	r := &Router{}
	okLookup := func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
	}
	ctx := t.Context()
	for i := range 5000 {
		host := fmt.Sprintf("cold-%d.example", i)
		if _, err := r.resolveCoordinated(ctx, host, okLookup); err != nil {
			t.Fatal(err)
		}
	}
	logSample("dns_cold_5000")

	for range 20000 {
		if _, err := r.resolveCoordinated(ctx, "cold-0.example", okLookup); err != nil {
			t.Fatal(err)
		}
	}
	logSample("dns_hot_20000")

	var burst sync.WaitGroup
	for range 64 {
		burst.Go(func() {
			for range 200 {
				if _, err := r.resolveCoordinated(ctx, "burst.example", okLookup); err != nil {
					t.Error(err)
				}
			}
		})
	}
	burst.Wait()
	logSample("dns_burst_64x200")
	r.Close()

	// 3. Recovery checks (natural vs explicit GC).
	time.Sleep(2 * time.Second)
	logSample("recovery_natural_2s")
	runtime.GC()
	logSample("recovery_after_gc")

	// 4. 10x connect/disconnect cycles (20 connections per cycle).
	for cycle := range 10 {
		pairs := make([]pair, 0, 20)
		for range 20 {
			c, u, wait := loopbackRelayPair(t)
			pairs = append(pairs, pair{c, u, wait})
		}
		for _, p := range pairs {
			p.wait()
		}
		if cycle == 0 || cycle == 4 || cycle == 9 {
			logSample(fmt.Sprintf("cycle_%02d_done", cycle+1))
		}
	}
	runtime.GC()
	logSample("cycles_10_after_gc")
}

// TestP2PolicyBaseline measures build allocations, retained live heap, and
// post-release recovery for a synthetic policy matching 965 rules, 313 domain
// targets, and 130 IP index records.
func TestP2PolicyBaseline(t *testing.T) {
	// Build synthetic ClientResource: 313 domain targets + 130 IP ranges = 443 unique destinations,
	// expanded with duplicate/additional protocol rules to total 965 rules.
	const (
		totalRules    = 965
		domainTargets = 313
		ipRecords     = 130
	)
	addresses := make([]map[string]any, 0, totalRules)
	for i := range domainTargets {
		addresses = append(addresses, map[string]any{
			"protocol": "tcp",
			"port":     "443",
			"host":     fmt.Sprintf("app-%03d.example.edu", i),
			"ip":       []string{fmt.Sprintf("192.0.2.%d", (i%250)+1)},
		})
	}
	for i := range ipRecords {
		octet2 := i / 64
		octet3 := i % 64
		addresses = append(addresses, map[string]any{
			"protocol": "tcp",
			"port":     "80-443",
			"host":     fmt.Sprintf("10.%d.%d.0/24", octet2, octet3),
		})
	}
	// Remaining rules: duplicate/extra port rules over the 313 domain targets.
	remaining := totalRules - len(addresses)
	for i := range remaining {
		addresses = append(addresses, map[string]any{
			"protocol": "tcp",
			"port":     fmt.Sprintf("%d", 8000+i%100),
			"host":     fmt.Sprintf("app-%03d.example.edu", i%domainTargets),
		})
	}
	rawJSON, err := json.Marshal(map[string]any{
		"data": map[string]any{
			"appList": map[string]any{
				"data": map[string]any{
					"appInfo": []any{map[string]any{
						"apps": []any{map[string]any{
							"id":          "synthetic-app",
							"accessModel": "L3VPN",
							"addressList": addresses,
						}},
					}},
				},
			},
			"sdpPolicy": map[string]any{
				"data": map[string]any{
					"clientOption": map[string]any{
						"dnsOption": map[string]any{"firstDNS": "192.0.2.53"},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := atrust.ParseResource(rawJSON, "")
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	runtime.GC()
	before := takeMemSample("p2_before")
	t.Log(before.String())

	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	snap, err := compileSessionPolicy(res)
	if err != nil {
		t.Fatalf("compileSessionPolicy: %v", err)
	}
	runtime.ReadMemStats(&msAfter)
	t.Logf("compileSessionPolicy: totalAlloc=%d B (%.1f KiB), mallocs=%d, ipLen=%d",
		msAfter.TotalAlloc-msBefore.TotalAlloc,
		float64(msAfter.TotalAlloc-msBefore.TotalAlloc)/1024,
		msAfter.Mallocs-msBefore.Mallocs,
		len(snap.ip),
	)

	// Measure retained live heap with snap alive.
	runtime.GC()
	runtime.GC()
	retained := takeMemSample("p2_retained")
	t.Log(retained.String())
	t.Logf("retained delta: HeapLive=%+.1f KiB", float64(int64(retained.heapLive)-int64(before.heapLive))/1024)
	runtime.KeepAlive(res)

	// Measure release after dropping snap and res.
	snap = policySnapshot{}
	res = nil
	runtime.GC()
	runtime.GC()
	released := takeMemSample("p2_released")
	t.Log(released.String())
	t.Logf("released delta vs before: HeapLive=%+.1f KiB", float64(int64(released.heapLive)-int64(before.heapLive))/1024)
}

func logMemoryClassBreakdown(t *testing.T, label string) {
	t.Helper()
	names := []string{
		"/memory/classes/total:bytes",
		"/memory/classes/heap/objects:bytes",
		"/memory/classes/heap/unused:bytes",
		"/memory/classes/heap/free:bytes",
		"/memory/classes/heap/released:bytes",
		"/memory/classes/heap/stacks:bytes",
		"/memory/classes/metadata/mcache/inuse:bytes",
		"/memory/classes/metadata/mspan/inuse:bytes",
		"/memory/classes/metadata/other:bytes",
		"/memory/classes/os-stacks:bytes",
		"/memory/classes/other:bytes",
		"/gc/heap/live:bytes",
		"/gc/cycles/total:gc-cycles",
		"/cpu/classes/gc/total:cpu-seconds",
		"/cpu/classes/total:cpu-seconds",
	}
	samples := make([]metrics.Sample, len(names))
	for i, n := range names {
		samples[i].Name = n
	}
	metrics.Read(samples)
	t.Logf("--- %s ---", label)
	t.Log(takeMemSample(label).String())
	for _, s := range samples {
		if s.Value.Kind() == metrics.KindUint64 {
			if strings.HasSuffix(s.Name, ":bytes") {
				t.Logf("  %-44s %8.1f KiB", s.Name, float64(s.Value.Uint64())/1024)
			} else {
				t.Logf("  %-44s %8d", s.Name, s.Value.Uint64())
			}
		} else if s.Value.Kind() == metrics.KindFloat64 {
			t.Logf("  %-44s %8.4f", s.Name, s.Value.Float64())
		}
	}
}

type pipePacketDevice struct{ net.Conn }

func (d pipePacketDevice) MTU() uint32                       { return 1500 }
func (d pipePacketDevice) ReadPacket(p []byte) (int, error)  { return d.Read(p) }
func (d pipePacketDevice) WritePacket(p []byte) (int, error) { return d.Write(p) }

func makeTLSConfigsForProfile(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	pool := x509.NewCertPool()
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}}, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}
}

// TestRealStackRSSAndCPUProfile runs the real Linux tun.Run packet loop +
// DNS UDP load + 50 concurrent TCP/TLS relay flows to produce RSS breakdown
// and pprof CPU/heap profiles.
func TestRealStackRSSAndCPUProfile(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// 1. Start real tun.Run packet loop with cached DNS lookup.
	dev, peer := net.Pipe()
	defer peer.Close()
	localIP := netip.MustParseAddr("198.19.0.1")
	dnsIP := netip.MustParseAddr("198.19.0.2")
	answerIP := netip.MustParseAddr("192.0.2.10")
	tunDone := make(chan error, 1)
	go func() {
		tunDone <- tun.Run(ctx, pipePacketDevice{dev}, tun.Options{
			LocalAddr:    localIP,
			DNS:          dnsIP,
			DomainPrefix: netip.MustParsePrefix("198.19.0.0/16"),
		}, nil, 0, func(context.Context, string) ([]netip.Addr, bool, time.Duration, error) {
			return []netip.Addr{answerIP}, false, 30 * time.Second, nil
		}, nil, nil)
	}()

	// Pre-build a valid IPv4/UDP DNS A query packet.
	qmsg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("portal.example.edu."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	qwire, err := qmsg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	udpQuery := dnsutil.EncodeUDPIPv4(localIP, dnsIP, 50000, 53, qwire)

	// 2. Start 25 plain TCP + 25 TLS-wrapped relay pairs.
	srvTLS, cliTLS := makeTLSConfigsForProfile(t)
	type flowPair struct {
		c, u net.Conn
		wait func()
	}
	pairs := make([]flowPair, 0, 50)
	for i := range 50 {
		if i < 25 {
			c, u, wait := loopbackRelayPair(t)
			pairs = append(pairs, flowPair{c, u, wait})
			continue
		}
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var rawClient, rawUp net.Conn
		wg.Go(func() { rawClient, _ = ln.Accept() })
		clientPeer, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		wg.Go(func() { rawUp, _ = ln.Accept() })
		upPeerRaw, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		ln.Close()

		srvUp := tls.Server(rawUp, srvTLS)
		cliUp := tls.Client(upPeerRaw, cliTLS)
		errCh := make(chan error, 1)
		go func() { errCh <- srvUp.Handshake() }()
		if err := cliUp.Handshake(); err != nil {
			t.Fatal(err)
		}
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		var relayDone sync.WaitGroup
		relayDone.Go(func() {
			defer rawClient.Close()
			defer srvUp.Close()
			relay.TCP(rawClient, srvUp, rawClient)
		})
		pairs = append(pairs, flowPair{clientPeer, cliUp, func() {
			clientPeer.Close()
			cliUp.Close()
			relayDone.Wait()
		}})
	}

	// 3. Drive mixed load for ~3 seconds: DNS UDP queries + bidirectional TCP/TLS traffic.
	var dnsReplies atomic.Int64
	var bytesMoved atomic.Int64
	loadCtx, loadCancel := context.WithTimeout(ctx, 3*time.Second)
	defer loadCancel()
	loadEnd := time.Now().Add(3 * time.Second)

	var wg sync.WaitGroup
	// Drain DNS replies on peer (set deadline once).
	wg.Go(func() {
		buf := make([]byte, 2048)
		_ = peer.SetReadDeadline(loadEnd)
		for loadCtx.Err() == nil {
			if _, err := peer.Read(buf); err != nil {
				return
			}
			dnsReplies.Add(1)
		}
	})
	// Send DNS queries continuously (set deadline once).
	wg.Go(func() {
		_ = peer.SetWriteDeadline(loadEnd)
		for loadCtx.Err() == nil {
			if _, err := peer.Write(udpQuery); err != nil {
				return
			}
		}
	})
	// Push bidirectional traffic across all 50 flows (set deadline once, not per packet).
	payload := make([]byte, 16<<10)
	for _, p := range pairs {
		_ = p.c.SetDeadline(loadEnd)
		_ = p.u.SetDeadline(loadEnd)
		wg.Go(func() {
			rbuf := make([]byte, 16<<10)
			for loadCtx.Err() == nil {
				if n, err := p.c.Write(payload); err == nil {
					bytesMoved.Add(int64(n))
				} else {
					break
				}
				if n, err := p.u.Read(rbuf); err == nil {
					bytesMoved.Add(int64(n))
				} else {
					break
				}
			}
		})
	}
	wg.Wait()

	logMemoryClassBreakdown(t, "peak_mixed_load")
	t.Logf("load summary: dnsReplies=%d bytesMoved=%.1f MiB", dnsReplies.Load(), float64(bytesMoved.Load())/(1024*1024))

	for _, p := range pairs {
		p.wait()
	}
	pairs = nil
	cancel()
	<-tunDone

	runtime.GC()
	runtime.GC()
	logMemoryClassBreakdown(t, "after_shutdown_gc")
}
