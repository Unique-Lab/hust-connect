// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type eventLog struct {
	t       *testing.T
	start   time.Time
	mu      sync.Mutex
	seq     int
	counts  map[string]int
	changed chan struct{}
	pause   string
}

func (e *eventLog) add(component, event, flow, outcome string) {
	e.mu.Lock()
	key := component + "/" + event
	e.counts[key]++
	e.seq++
	b, _ := json.Marshal(map[string]any{"case_id": e.t.Name(), "seq": e.seq, "elapsed_ms": time.Since(e.start).Milliseconds(), "component": component, "event": event, "flow_id": flow, "outcome": outcome})
	e.t.Logf("EVENT %s", b)
	close(e.changed)
	e.changed = make(chan struct{})
	paused := e.pause == key
	e.mu.Unlock()
	if paused {
		<-e.t.Context().Done()
	}
}

func (e *eventLog) count(component, event string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.counts[component+"/"+event]
}

func (e *eventLog) wait(ctx context.Context, component, event string) bool {
	for {
		e.mu.Lock()
		seen := e.counts[component+"/"+event] > 0
		ch := e.changed
		e.mu.Unlock()
		if seen {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ch:
		}
	}
}

type lab struct {
	dir, state, ca, sid, http, socks string
	peer                             string
	cert                             tls.Certificate
	events                           *eventLog
	dns                              *dnsRecorder
	env                              []string
	reserved                         []net.Listener
}

func (l *lab) release() {
	for _, ln := range l.reserved {
		ln.Close()
	}
	l.reserved = nil
}

func newLab(t *testing.T) *lab {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 || os.Geteuid() == 0 {
		t.Fatal("use scripts/test-e2e.sh in an isolated non-root namespace")
	}
	checkVersion(t)
	l := newFixture(t)
	l.dns = startDNS(t)
	return l
}

func newFixture(t *testing.T) *lab {
	l := &lab{dir: t.TempDir(), events: &eventLog{t: t, start: time.Now(), counts: make(map[string]int), changed: make(chan struct{})}}
	var id [16]byte
	rand.Read(id[:])
	l.sid = fmt.Sprintf("%x", id)
	l.state = filepath.Join(l.dir, "state.json")
	l.cert, l.ca = issueCertificate(t, l.dir)
	l.reserved = []net.Listener{reserve(t), reserve(t)}
	l.http = l.reserved[0].Addr().String()
	l.socks = l.reserved[1].Addr().String()

	return l
}

func issueCertificate(t *testing.T, dir string, ips ...net.IP) (tls.Certificate, string) {
	return issueNamedCertificate(t, dir, []string{"portal.campus.test", "localhost"}, ips...)
}

func issueNamedCertificate(t *testing.T, dir string, names []string, ips ...net.IP) (tls.Certificate, string) {
	t.Helper()
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	root, leaf := key(), key()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline lab"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &root.PublicKey, root)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	server := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, IPAddresses: append([]net.IP{net.IPv4(127, 0, 0, 1)}, ips...), DNSNames: names, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, server, ca, &leaf.PublicKey, root)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: leaf}, path
}

func proxyClient(addr string) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: addr})}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func campusHandler(l *lab) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.events.add("service", "hit", r.URL.Path, "ok")
		fmt.Fprint(w, "campus:"+r.URL.Path)
	})
}
