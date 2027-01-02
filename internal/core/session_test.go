// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
)

func policyResponse(t *testing.T, apps string) *atrust.ClientResource {
	t.Helper()
	r, err := atrust.ParseResource([]byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[`+apps+`]}]}}}}`), "gateway.example")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTUNDNSChecksAllRulesBeforeDial(t *testing.T) {
	for _, pattern := range []string{"a.example", "*.example"} {
		t.Run(pattern, func(t *testing.T) {
			r := policyResponse(t, `{"accessModel":"L3VPN","id":"http","addressList":[{"host":"a.example","protocol":"tcp","port":"80"}]},
 {"accessModel":"L3VPN","id":"https","addressList":[{"host":"`+pattern+`","protocol":"tcp","port":"443","ip":["192.0.2.8"]}]}`)
			stack := &capturingStack{}
			router := newSessionRouter(stack, mustCompilePolicy(t, r), nil, nil)
			defer router.Close()
			ips, captured, err := router.LookupTUNHost(t.Context(), "A.EXAMPLE.")
			if err != nil || !captured || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.8") {
				t.Errorf("DNS: %v %v %v", ips, captured, err)
			}
			if _, err := router.dialContext(t.Context(), "tcp4", "a.example:80"); err == nil || len(stack.routes) != 0 {
				t.Fatal("borrowed static address from another port")
			}
			if _, err := router.dialContext(t.Context(), "tcp4", "a.example:443"); err != nil || len(stack.routes) != 1 || stack.routes[0].AppID != "https" {
				t.Fatalf("HTTPS: %v %v", stack.routes, err)
			}
		})
	}
}

func TestPolicySummaryWithoutRouteDebug(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(previous)
	snapshot := mustCompilePolicy(t, policyResponse(t, `{"accessModel":"L3VPN","id":"ok","addressList":[
  {"host":"sensitive.example","protocol":"tcp","port":"oops"},
  {"host":"a.example","protocol":"tcp","port":"443","ip":["192.0.2.1"]},
  {"host":"::1","protocol":"udp","port":"53"}]}`))
	stack := &capturingStack{}
	router := newSessionRouter(stack, snapshot, nil, nil)
	defer router.Close()
	c := &Connection{router: router, lifecycle: t.Context()}
	if _, err := c.DialContext(t.Context(), "tcp", "a.example:443"); err != nil || len(stack.routes) != 1 || stack.routes[0].AppID != "ok" {
		t.Fatalf("valid route lost: %v %v", stack.routes, err)
	}
	if ips, captured, err := router.LookupTUNHost(t.Context(), "a.example"); err != nil || !captured || len(ips) != 1 {
		t.Fatalf("valid TUN capture lost: %v %v %v", ips, captured, err)
	}
	if !strings.Contains(buf.String(), "accepted=1 filtered=1 failed=1") || !strings.Contains(buf.String(), "invalid_port") || strings.Contains(buf.String(), "sensitive") {
		t.Fatalf("summary = %q", buf.String())
	}
}

func TestSharedIPUsesHostnameWhenAvailable(t *testing.T) {
	r := policyResponse(t, `{"accessModel":"L3VPN","id":"a","addressList":[{"host":"a.example","protocol":"tcp","port":"443","ip":["192.0.2.8"]}]},
 {"accessModel":"L3VPN","id":"b","addressList":[{"host":"b.example","protocol":"tcp","port":"443","ip":["192.0.2.8"]}]}`)
	stack := &capturingStack{}
	router := newSessionRouter(stack, mustCompilePolicy(t, r), nil, nil)
	defer router.Close()
	c := &Connection{router: router, lifecycle: t.Context()}
	for host, want := range map[string]string{"b.example": "b", "192.0.2.8": "a"} {
		if _, err := c.DialContext(t.Context(), "tcp", host+":443"); err != nil || stack.routes[len(stack.routes)-1].AppID != want {
			t.Fatalf("%s: %v %v", host, stack.routes, err)
		}
	}
}

func TestReconnectReplacesPolicyAndCapture(t *testing.T) {
	var previous uint64
	for _, last := range []string{"1", "2"} {
		host, ip := "service"+last+".example", "192.0.2."+last
		r := policyResponse(t, `{"accessModel":"L3VPN","id":"`+last+`","addressList":[{"host":"`+host+`","protocol":"tcp","port":"443","ip":["`+ip+`"]}]}`)
		stack := &capturingStack{}
		router := newSessionRouter(stack, mustCompilePolicy(t, r), nil, nil)
		defer router.Close()
		c := &Connection{router: router, lifecycle: t.Context()}
		prefixes, domains := c.TUNPrefixes(), c.TUNDomains()
		slices.Sort(domains)
		if router.policy.generation <= previous || !slices.Equal(domains, []string{"hust.edu.cn", host, "tjmu.edu.cn"}) || !slices.Equal(prefixes, []netip.Prefix{netip.MustParsePrefix(ip + "/32")}) {
			t.Fatalf("capture %v %v", prefixes, domains)
		}
		if _, err := c.DialContext(t.Context(), "tcp", host+":443"); err != nil || len(stack.routes) != 1 || stack.routes[0].AppID != last || stack.ips[0].String() != ip {
			t.Fatalf("dial %v %v %v", stack.routes, stack.ips, err)
		}
		answer, err := router.resolveCoordinated(t.Context(), "shared.example", func(context.Context) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ip)}, nil })
		if err != nil || len(answer) != 1 || answer[0].String() != ip {
			t.Fatalf("stale cache: %v %v", answer, err)
		}
		previous = router.policy.generation
	}
}

func TestProxyNeverRetriesDeniedPublicTCPDirect(t *testing.T) {
	r := policyResponse(t, `{"accessModel":"L3VPN","id":"denied-tcp","addressList":[{"host":"210.42.108.232","protocol":"tcp","port":"443"}]}`)
	router := newSessionRouter(tunTestVPN{t: t}, mustCompilePolicy(t, r), nil, nil)
	defer router.Close()
	c := &Connection{router: router, lifecycle: t.Context()}
	if _, err := c.DialContext(t.Context(), "tcp", "210.42.108.232:443"); !errors.Is(err, atrust.ErrTCPTunnelConnectionNotAllowed) {
		t.Fatalf("denied: %v", err)
	}
}

func mustCompilePolicy(t *testing.T, r *atrust.ClientResource) policySnapshot {
	t.Helper()
	policy, err := compileSessionPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestEmptyAndInvalidPolicies(t *testing.T) {
	for _, apps := range []string{"", `{"accessModel":"WEB","addressList":[{"host":"192.0.2.1","protocol":"tcp","port":"443"}]}`} {
		snapshot := mustCompilePolicy(t, policyResponse(t, apps))
		direct := errors.New("direct")
		router := newSessionRouter(nil, snapshot, func(context.Context, string, string) (net.Conn, error) { return nil, direct }, nil)
		defer router.Close()
		c := &Connection{router: router, lifecycle: t.Context()}
		if _, err := c.DialContext(t.Context(), "tcp", "192.0.2.1:443"); !errors.Is(err, direct) {
			t.Fatalf("empty policy: %v", err)
		}
		if len(snapshot.ip.TUNPrefixes()) != 0 {
			t.Fatalf("unexpected routes %v", snapshot.ip)
		}
	}
	_, err := compileSessionPolicy(policyResponse(t, `{"accessModel":"L3VPN","addressList":[{"host":"192.0.2.1","protocol":"tcp","port":"oops"}]}`))
	var setup *atrust.SetupError
	if !errors.As(err, &setup) || setup.Stage != atrust.SetupResources || !strings.Contains(err.Error(), "invalid_port") {
		t.Fatalf("setup error = %v", err)
	}
}

func TestTUNDNSDoesNotRotateDialAddresses(t *testing.T) {
	raw := policyResponse(t, `{"id":"a","accessModel":"L3VPN","addressList":[{"host":"*.example","protocol":"tcp","port":"443","ip":["192.0.2.1","192.0.2.2"]}]}`)
	stack := &capturingStack{}
	r := newSessionRouter(stack, mustCompilePolicy(t, raw), nil, nil)
	defer r.Close()
	for i, host := range []string{"a.example", "b.example"} {
		if ips, ok, err := r.LookupTUNHost(t.Context(), host); err != nil || !ok || len(ips) == 0 {
			t.Fatalf("TUN lookup %v %v %v", ips, ok, err)
		}
		if _, err := r.dialContext(t.Context(), "tcp4", host+":443"); err != nil {
			t.Fatal(err)
		}
		if stack.ips[i] != testIPv4(192, 0, 2, byte(i+1)) {
			t.Errorf("dial %d used %s after synthetic DNS", i, stack.ips[i])
		}
	}
}

func TestMappedIPv4PolicyRange(t *testing.T) {
	raw := policyResponse(t, `{"id":"mapped","accessModel":"L3VPN","addressList":[{"host":"::ffff:192.0.2.9/120","protocol":"tcp","port":"443"}]}`)
	p := mustCompilePolicy(t, raw)
	if got := p.ip.TUNPrefixes(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
		t.Fatalf("mapped /120 capture: %v", got)
	}
}

func TestRunTUNPreservesDeviceErrors(t *testing.T) {
	readErr := errors.New("device read failed")
	closeErr := errors.New("device close failed")
	router := newRouter(nil, nil, nil, nil)
	defer router.Close()
	connection := &Connection{lifecycle: t.Context(), router: router, tunReady: true}
	device := &failedTUNDevice{readErr: readErr, closeErr: closeErr}
	err := connection.RunTUN(t.Context(), device, TUNOptions{
		LocalAddr:    netip.MustParseAddr("192.0.2.1"),
		DNS:          netip.MustParseAddr("192.0.2.53"),
		DomainPrefix: netip.MustParsePrefix("198.18.0.0/24"),
	}, nil)
	var cleanup *TUNCloseError
	if !errors.As(err, &cleanup) || !errors.Is(cleanup, closeErr) || errors.Is(cleanup, readErr) || !errors.Is(err, readErr) || device.closes != 1 {
		t.Fatalf("RunTUN returned %v and device closed %d times", err, device.closes)
	}
}

type failedTUNDevice struct {
	PacketDevice
	readErr, closeErr error
	closes            int
}

func (*failedTUNDevice) MTU() uint32                           { return 1400 }
func (device *failedTUNDevice) ReadPacket([]byte) (int, error) { return 0, device.readErr }
func (device *failedTUNDevice) Close() error {
	device.closes++
	return device.closeErr
}

func TestRunTUNRejectsEmptyRead(t *testing.T) {
	router := newRouter(nil, nil, nil, nil)
	defer router.Close()
	c := &Connection{lifecycle: t.Context(), router: router, tunReady: true}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	dev := &failedTUNDevice{}
	err := c.RunTUN(ctx, dev, TUNOptions{LocalAddr: netip.MustParseAddr("192.0.2.1"), DNS: netip.MustParseAddr("192.0.2.53"), DomainPrefix: netip.MustParsePrefix("198.18.0.0/24")}, nil)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || dev.closes != 1 {
		t.Fatalf("empty read: err=%v closes=%d", err, dev.closes)
	}
}
