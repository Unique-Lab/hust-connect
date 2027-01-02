// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bufio"
	"bytes"

	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"

	"testing"
	"time"
)

// The counterfactual service must really be reachable. A different marker
// and a request log distinguish an accidental direct path from the tunnel.
func publicOrigin(t *testing.T, l *lab) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.events.add("public", "hit", r.URL.Path, "ok")
		fmt.Fprint(w, "public:"+r.URL.Path)
	}))
	t.Cleanup(server.Close)
	l.dns.answer("public.test", netip.MustParseAddr("127.0.0.1"))
	return server.Listener.Addr().String()
}

func checkPublic(t *testing.T, l *lab, addr string) {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	r, err := client.Get("http://public.test:" + port + "/control")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	if err != nil || r.StatusCode != 200 || string(data) != "public:/control" || l.events.count("public", "hit") != 1 || l.dns.count("public.test") == 0 {
		t.Fatal("direct origin control failed")
	}
}

func TestCLIDeniedFallback(t *testing.T) {
	l := newLab(t)
	addr := publicOrigin(t, l)
	_, port, _ := net.SplitHostPort(addr)
	s := setup(t, l, true, denyDirectOrigin{campusHandler(l), netip.MustParseAddrPort(addr)})
	s.g.setPolicy(fmt.Sprintf(`{"id":"denied","nodeGroupId":"major","accessModel":"L3VPN","addrPretend":false,"addressList":[{"protocol":"tcp","host":"denied.test","port":%q,"ip":["127.0.0.1"]}]}`, port), "")
	p := s.connect(t)
	// The static address also generates an IP rule, so use a direct client
	// to prove reachability of exactly the same origin before testing denial.
	direct := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	r, err := direct.Get("http://" + addr + "/control")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 || l.events.count("public", "hit") != 1 {
		t.Fatal("origin unreachable")
	}
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	r, err = client.Get("http://denied.test:" + port + "/denied")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	s.stop(t, p)
	if r.StatusCode != 502 || l.events.count("node", "denied") != 1 || l.events.count("public", "hit") != 1 || l.events.count("service", "hit") != 0 || l.dns.count("denied.test") != 0 {
		t.Fatal("manual proxy denial allowed direct fallback")
	}
}

func echoConn(l *lab, host string) (*net.TCPConn, *bufio.Reader, error) {
	c, err := net.DialTimeout("tcp", l.http, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	target := host + ":8090"
	_, err = fmt.Fprintf(c, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil, nil, fmt.Errorf("CONNECT returned %d", resp.StatusCode)
	}
	return c.(*net.TCPConn), br, nil
}

func echoTransfer(l *lab, host string, id byte) error {
	c, r, err := echoConn(l, host)
	if err != nil {
		return err
	}
	defer c.Close()
	data := bytes.Repeat([]byte{id, 0, 0xff, 0x44}, 64<<10)
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(data)
		if err == nil {
			err = c.CloseWrite()
		}
		written <- err
	}()
	reply, err := io.ReadAll(io.LimitReader(r, int64(len(data)+5)))
	writeErr := <-written
	if err != nil || writeErr != nil || !bytes.Equal(reply, append(data, "done"...)) {
		return fmt.Errorf("echo flow %d: received %d bytes, read %v write %v", id, len(reply), err, writeErr)
	}
	return nil
}

func TestCLITunnelTransfer(t *testing.T) {
	l, host := l3Lab(t, "echo")
	errs := make(chan error, 2)
	for i := range 2 {
		go func() { errs <- echoTransfer(l, host, byte(i)) }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if l.events.count("l3", "authorized") != 1 || l.events.count("l3", primaryDNS+"/udp") == 0 || l.events.count("l3", "echo_eof") != 2 || l.events.count("node", "tcp") != 2 {
		t.Fatal("missing L3 UDP DNS, TCP data or half-close")
	}
}

func TestCLIUnsupportedL3(t *testing.T) {
	l := newLab(t)
	addr := publicOrigin(t, l)
	_, port, _ := net.SplitHostPort(addr)
	s := setup(t, l, false, campusHandler(l))
	s.g.setPolicy(fmt.Sprintf(`{"id":"l3","nodeGroupId":"major","accessModel":"L3VPN","enableTCPPrefL3":true,"addressList":[{"protocol":"tcp","host":"public.test","port":%q,"ip":["127.0.0.1"]}]}`, port), "")
	p := s.connect(t)
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	r, err := client.Get("http://public.test:" + port + "/unsupported")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusBadGateway || l.events.count("public", "hit") != 0 || l.events.count("node", "tcp") != 0 || l.events.count("node", "vip") != 0 || l.dns.count("public.test") != 0 {
		t.Fatal("unsupported L3 route did not fail closed")
	}
	s.fetch(t, "/after", 200)
	s.stop(t, p)
}
