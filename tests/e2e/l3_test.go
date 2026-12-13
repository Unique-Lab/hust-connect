// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
)

const l3Policy = `{"id":"l3","nodeGroupId":"major","accessModel":"L3VPN","enableTCPPrefL3":true,"addressList":[
 {"protocol":"all","host":"202.114.0.131","port":"53"},
 {"protocol":"all","host":"202.114.0.242","port":"53"},
 {"protocol":"all","host":"192.0.2.53","port":"53"},
 {"protocol":"tcp","host":"*.dynamic.test","port":"8090"},
 {"protocol":"udp","host":"udp-only.test","port":"1-65535"},
 {"protocol":"tcp","host":"192.0.2.20","port":"8090"}
 ]}`

func l3Scenario(t *testing.T, mode string) (*scenario, string) {
	t.Helper()
	l := newLab(t)
	host := "lab-" + l.sid[:8] + ".hust.edu.cn"
	if mode == "gateway" {
		host = "a.dynamic.test"
	}
	l.dns.answer(host, netip.MustParseAddr("127.0.0.1"))
	v := &virtualCampus{Handler: campusHandler(l), sid: l.sid, host: host, mode: mode, record: func(event string) { l.events.add("l3", event, "", "ok") }}
	s := setup(t, l, false, v)
	s.g.setPolicy(l3Policy, gatewayDNS)
	t.Cleanup(func() {
		if l.dns.count(host) != 0 || l.events.count("node", "node_error") != 0 || l.events.count("l3", "dns_error") != 0 || l.events.count("l3", "service_error") != 0 {
			t.Error("unexpected DNS leak or peer error")
		}
	})
	return s, host
}

func l3Lab(t *testing.T, mode string) (*lab, string) {
	t.Helper()
	s, host := l3Scenario(t, mode)
	p := s.connect(t)
	t.Cleanup(func() { s.stop(t, p) })
	return s.lab, host
}

func l3Fetch(l *lab, target, path string) error {
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	r, err := client.Get("http://" + target + path)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	if err != nil {
		return err
	}
	if r.StatusCode != 200 || string(body) != "campus:"+path {
		return fmt.Errorf("unexpected HTTP %d or incorrect service ID", r.StatusCode)
	}
	return nil
}

func TestCLIDNSViews(t *testing.T) {
	for _, mode := range []string{"gateway", "campus"} {
		t.Run(mode, func(t *testing.T) {
			l, host := l3Lab(t, mode)
			if err := l3Fetch(l, host+":8090", "/views"); err != nil {
				t.Fatal(err)
			}
			if err := l3Fetch(l, "portal.campus.test:8080", "/static"); err != nil {
				t.Fatal(err)
			}
			checkPublic(t, l, publicOrigin(t, l))
			want, wrong := primaryDNS, gatewayDNS
			if mode == "gateway" {
				want, wrong = wrong, want
			}
			if l.events.count("l3", want+"/udp") != 1 || l.events.count("l3", wrong+"/udp")+l.events.count("l3", wrong+"/tcp") != 0 || l.events.count("service", "hit") != 2 || l.events.count("node", "tcp") != 1 || l.dns.count("portal.campus.test") != 0 {
				t.Fatal("incorrect DNS view or route")
			}
		})
	}
}

func TestCLIDNSFallback(t *testing.T) {
	for _, mode := range []string{"udp-drop", "failover"} {
		t.Run(mode, func(t *testing.T) {
			l, host := l3Lab(t, mode)
			if err := l3Fetch(l, host+":8090", "/fallback"); err != nil {
				t.Fatal(err)
			}
			want := primaryDNS + "/tcp"
			if mode == "failover" {
				want = secondaryDNS + "/udp"
			}
			if l.events.count("l3", primaryDNS+"/udp") == 0 || l.events.count("l3", want) == 0 || l.events.count("service", "hit") != 1 {
				t.Fatal("missing DNS fallback")
			}
		})
	}
}

func TestCLIDNSFailure(t *testing.T) {
	l, host := l3Lab(t, "nxdomain")
	addr := publicOrigin(t, l)
	checkPublic(t, l, addr)
	_, port, _ := net.SplitHostPort(addr)
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	r, err := client.Get("http://" + host + ":" + port + "/failure")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if l.events.count("public", "hit") != 1 || r.StatusCode != http.StatusBadGateway || l.events.count("l3", primaryDNS+"/udp") == 0 || l.events.count("l3", secondaryDNS+"/udp") == 0 || l.events.count("service", "hit") != 0 {
		t.Fatal("missing negative DNS outcome", r.StatusCode)
	}
}

func TestCLIDNSMulti(t *testing.T) {
	s, host := l3Scenario(t, "multi")
	l := s.lab
	p := s.connect(t)
	var workers sync.WaitGroup
	errs := make(chan error, 4)
	for i := range 4 {
		workers.Go(func() { errs <- l3Fetch(l, host+":8090", fmt.Sprintf("/multi-%d", i)) })
	}
	workers.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if l.events.count("l3", primaryDNS+"/udp") != 1 || l.events.count("service", "hit") != 4 {
		t.Fatal("concurrent requests did not share one lookup")
	}
	s.stop(t, p)
	// Keep the service route but revoke the DNS resources before resuming.
	// A stale cached answer would still reach the HTTP endpoint.
	s.g.setPolicy(`{"id":"l3","nodeGroupId":"major","accessModel":"L3VPN","enableTCPPrefL3":true,"addressList":[{"protocol":"tcp","host":"192.0.2.20","port":"8090"}]}`, "")
	p = s.connect(t)
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	r, err := client.Get("http://" + host + ":8090/resumed")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	s.stop(t, p)
	if r.StatusCode != http.StatusBadGateway || l.events.count("service", "hit") != 4 || l.events.count("l3", primaryDNS+"/udp") != 1 {
		t.Fatal("old DNS answer or policy survived restart")
	}
}

func TestCLIRouting(t *testing.T) {
	l, _ := l3Lab(t, "gateway")
	for _, tc := range []struct {
		target, path string
		tcp, l3      int
	}{
		{"192.0.2.10:8080", "/tcp", 1, 0},
		{"192.0.2.20:8090", "/l3", 0, 1},
		{"a.dynamic.test:8090", "/wildcard", 0, 1},
	} {
		beforeTCP, beforeL3 := l.events.count("node", "tcp"), l.events.count("l3", "service_authorized")
		if err := l3Fetch(l, tc.target, tc.path); err != nil {
			t.Fatal(err)
		}
		if l.events.count("node", "tcp")-beforeTCP != tc.tcp || l.events.count("l3", "service_authorized")-beforeL3 != tc.l3 {
			t.Fatalf("wrong transport for %s", tc.target)
		}
	}
	addr := publicOrigin(t, l)
	checkPublic(t, l, addr)
	_, port, _ := net.SplitHostPort(addr)
	client := proxyClient(l.http)
	defer client.CloseIdleConnections()
	// These names match a suffix or an exact resource, but the port or
	// protocol does not match. Both must resolve and connect directly.
	for _, host := range []string{"wrong-port.dynamic.test", "udp-only.test"} {
		l.dns.answer(host, netip.MustParseAddr("127.0.0.1"))
		r, err := client.Get("http://" + host + ":" + port + "/" + host)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		r.Body.Close()
		if err != nil || string(data) != "public:/"+host || l.dns.count(host) == 0 {
			t.Fatalf("wrong direct route for %s", host)
		}
	}
	if l.events.count("public", "hit") != 3 || l.events.count("l3", "service_authorized") != 2 {
		t.Fatal("unexpected direct or L3 flow count")
	}
	if l.dns.count("public.test") == 0 || l.events.count("node", "tcp") != 1 || l.events.count("service", "hit") != 3 || l.events.count("l3", gatewayDNS+"/udp") != 1 {
		t.Fatal("incorrect routing")
	}
}

func TestCLISharedIP(t *testing.T) {
	l := newLab(t)
	s := setup(t, l, false, sharedIPHandler{campusHandler(l)})
	s.g.setPolicy(`{"id":"suffix","nodeGroupId":"major","accessModel":"L3VPN","addrPretend":false,"addressList":[{"protocol":"tcp","host":"*.campus.test","port":"8080","ip":["192.0.2.10"]}]},
 {"id":"alias","nodeGroupId":"major","accessModel":"L3VPN","addrPretend":false,"addressList":[{"protocol":"tcp","host":"alias.campus.test","port":"8080","ip":["192.0.2.10"]}]}`, "")
	p := s.connect(t)
	defer s.stop(t, p)
	for _, host := range []string{"portal", "alias"} {
		if err := l3Fetch(l, host+".campus.test:8080", "/"+host); err != nil {
			t.Fatal(err)
		}
		if l.dns.count(host+".campus.test") != 0 || l.events.count("node", "resource_"+host) != 1 {
			t.Fatalf("incorrect resource for %s", host)
		}
	}
	if l.events.count("service", "hit") != 2 {
		t.Fatal("service hits")
	}
}
