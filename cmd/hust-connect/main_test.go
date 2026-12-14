// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/platform"
	"github.com/Unique-Lab/hust-connect/internal/state"
)

func TestParseTUNMode(t *testing.T) {
	opts, err := parseOptions([]string{"--mode", "tun", "--state-file", "test-session.json", "--socks-bind=", "--http-bind="}, io.Discard)
	if platform.Supported {
		if err != nil || opts.Mode != "tun" {
			t.Fatalf("options = %+v, error = %v", opts, err)
		}
	} else if err == nil {
		t.Fatal("accepted Linux TUN on an unsupported platform")
	}
}

func isolateProxyJournal(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"HOME", "LOCALAPPDATA", "XDG_STATE_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(name, dir)
	}
	return filepath.Join(dir, "hust-connect", "system-proxy.json")
}

func brokenProxyJournal(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("the system proxy journal uses the OS account directory, not the test environment")
	}
	path := isolateProxyJournal(t)
	if err := state.Save(path, []byte("broken journal")); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStartupStopsBeforeLoginWithUnrecoverableProxy(t *testing.T) {
	path := brokenProxyJournal(t)
	for _, mode := range []controller.Mode{controller.ModeManual, controller.ModeTUN} {
		cfg := options{loginMode: "browser", Options: controller.Options{Mode: mode, StateFile: filepath.Join(t.TempDir(), "session.json")}}
		err := run(t.Context(), cfg)
		if err == nil || !strings.Contains(err.Error(), "--recover-system-proxy") {
			t.Fatalf("mode %s startup error = %v", mode, err)
		}
		if got, err := state.Load(path); err != nil || string(got) != "broken journal" {
			t.Fatalf("journal changed: %q, %v", got, err)
		}
	}
}

func TestRunWithSavedSession(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Process.Signal(os.Interrupt) is unsupported on Windows")
	}
	if len(os.Args) > 2 && os.Args[2] == "--" {
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		return
	}

	isolateProxyJournal(t)
	node, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	const savedSID = "saved-test-session"
	const resource = `{"code":0,"data":{"appList":{"data":{
		"appInfo":[{"apps":[{"id":"campus-app","nodeGroupID":"test-group","accessModel":"L3VPN",
		"addressList":[{"protocol":"tcp","port":"80","host":"campus.test","ip":["192.0.2.10"]}]}]}],
		"config":{"nodeGroupConf":{"majorNodeGroup":{"id":"test-group"},"nodeGroupList":[{
		"id":"test-group","addressInfo":[{"type":"wan","address":%q}]}]}}}},
		"sdpPolicy":{"data":{"clientOption":{"tun0rtt":{"enable":true}}}}}}`
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/manifest":
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/passport/v1/public/authConfig", "/passport/v1/user/onlineInfo", "/controller/v1/user/clientResource":
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != savedSID {
				t.Errorf("%s missing saved SID", r.URL.Path)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/passport/v1/public/authConfig":
				fmt.Fprint(w, `{"code":0,"data":{"isLogin":1}}`)
			case "/passport/v1/user/onlineInfo":
				fmt.Fprint(w, `{"code":0,"data":{"username":"test-user"}}`)
			default:
				fmt.Fprintf(w, resource, node.Addr().String())
			}
		default:
			t.Errorf("unexpected gateway request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer gateway.Close()
	stopNode := startTestNode(t, tls.NewListener(node, &tls.Config{Certificates: gateway.TLS.Certificates}), savedSID)
	defer stopNode()

	dir := t.TempDir()
	caPath, statePath := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "state.json")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gateway.Certificate().Raw})
	if err := os.WriteFile(caPath, ca, 0600); err != nil {
		t.Fatal(err)
	}
	gatewayHost := gateway.Listener.Addr().String()
	stateData, err := json.Marshal(auth.ClientAuthData{
		Gateway:  gatewayHost,
		DeviceID: "00112233445566778899aabbccddeeff",
		Cookies:  []auth.Cookie{{Host: gatewayHost, Scheme: "https", Name: "sid", Value: savedSID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, stateData, 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunWithSavedSession$", "--",
		"--diagnostics", "--gateway", gatewayHost, "--ca-file", caPath, "--state-file", statePath,
		"--login", "qr", "--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0")
	var summary bytes.Buffer
	cmd.Stdout = &summary
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready, done := make(chan string, 1), make(chan struct{})
	var waitErr error
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			line := scanner.Text()
			t.Log(line)
			if _, address, found := strings.Cut(line, "HTTP proxy listening on "); found {
				ready <- address
			}
		}
		waitErr = cmd.Wait()
	}()
	defer func() {
		cancel()
		<-done
	}()

	var proxyAddr string
	select {
	case proxyAddr = <-ready:
	case <-done:
		t.Fatalf("CLI exited before becoming ready: %v", waitErr)
	case <-ctx.Done():
		t.Fatal("CLI did not start its proxy")
	}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr}),
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	checkResponse := func(target string, wantStatus int, wantBody string) {
		t.Helper()
		resp, err := client.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != wantStatus || string(body) != wantBody {
			t.Fatalf("GET %s = %d %q, %v; want %d %q", target, resp.StatusCode, body, err, wantStatus, wantBody)
		}
	}
	checkResponse("http://campus.test/", http.StatusOK, "via tunnel")
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	checkResponse("http://campus.test/", http.StatusBadGateway, "upstream request failed\n")
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "direct")
	}))
	defer direct.Close()
	checkResponse(direct.URL, http.StatusOK, "direct")

	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if waitErr != nil {
			t.Fatalf("CLI failed after SIGINT: %v", waitErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CLI did not exit after SIGINT")
	}
	report := summary.String()
	for _, line := range strings.Split(strings.TrimSpace(report), "\n") {
		if line == "PASS" {
			continue
		}
		stamp, _, ok := strings.Cut(strings.TrimPrefix(line, "INFO "), " [diagnostics] ")
		if _, err := time.Parse("2006-01-02T15:04:05.000Z", stamp); err != nil || !ok || !strings.HasPrefix(line, "INFO ") {
			t.Fatalf("inconsistent diagnostic format: %q", line)
		}
	}
	if !strings.Contains(report, "verify_node=true") || strings.Count(report, "ready=manual proxy=ok") != 1 || !strings.Contains(report, "result=") {
		t.Fatalf("missing diagnostics: %q", report)
	}
	remaining := report
	for _, field := range []string{"stage=prepare", "stage=listen", "stage=gateway", "stage=sign-in", "stage=resources", "stage=probe", "stage=tunnel", "stage=running", "stage=stopped", "reason=stopped", "online_ms=", "tracked_flows=", "dns_cache_hits="} {
		_, rest, ok := strings.Cut(remaining, field)
		if !ok {
			t.Fatalf("missing or unordered %s: %s", field, report)
		}
		remaining = rest
	}
	for _, private := range []string{savedSID, gatewayHost, "test-user", "campus.test", "192.0.2.10", dir, proxyAddr} {
		if strings.Contains(report, private) {
			t.Fatal("private data in CLI summary")
		}
	}
}

func startTestNode(t *testing.T, listener net.Listener, sid string) func() {
	t.Helper()
	var connections sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer connections.Wait()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Go(func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if err := serveTestNode(conn, sid); err != nil {
					t.Error(err)
				}
			})
		}
	}()
	return func() {
		_ = listener.Close()
		<-done
	}
}

func serveTestNode(conn net.Conn, sid string) error {
	var header [7]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil // Reachability probes complete only the TLS handshake.
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[5:]))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return err
	}
	var request struct{ SID, AppID string }
	if err := json.Unmarshal(payload, &request); err != nil || request.SID != sid {
		return fmt.Errorf("unexpected tunnel authentication: %v", err)
	}
	const success = `{"code":0}`
	switch header[2] {
	case 0xd0: // VIP request, with a fixed-size IPv4 destination.
		if _, err := io.CopyN(io.Discard, conn, 10); err != nil {
			return err
		}
		response := append([]byte{0x05, 0xd0, 0x53, 0x00, 0x00, byte(len(success))}, success...)
		response = append(response, 0x05, 0x00, 0x7f, 0x01, 10, 0, 0, 2, 0, 0)
		_, err := conn.Write(response)
		return err
	case 0x81: // TCP CONNECT. Accept the IP or domain form of the destination.
		if request.AppID != "campus-app" {
			return fmt.Errorf("wrong TCP tunnel resource: %q", request.AppID)
		}
		reader := bufio.NewReader(conn)
		var destination [4]byte
		if _, err := io.ReadFull(reader, destination[:]); err != nil {
			return err
		}
		if destination[2] != 0 {
			return fmt.Errorf("TCP tunnel mode followed resource policy instead of manifest")
		}
		length := 4
		if destination[3] == 3 {
			n, err := reader.ReadByte()
			if err != nil {
				return err
			}
			length = int(n)
		}
		if _, err := io.CopyN(io.Discard, reader, int64(length+2)); err != nil {
			return err
		}
		response := append([]byte{0x05, 0x81, 0x53, 0x00, 0x00, byte(len(success))}, success...)
		response = append(response, 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
		if _, err := conn.Write(response); err != nil {
			return err
		}
		if _, err := http.ReadRequest(reader); err != nil {
			return err
		}
		_, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nvia tunnel")
		return err
	default:
		return fmt.Errorf("unexpected tunnel type: %x", header[2])
	}
}

func TestOnlyCanceledDoesNotHideCleanupFailure(t *testing.T) {
	cleanup := errors.New("close TUN device")
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false}, {context.Canceled, true},
		{fmt.Errorf("stop: %w", context.Canceled), true},
		{errors.Join(context.Canceled, fmt.Errorf("stop: %w", context.Canceled)), true},
		{fmt.Errorf("stop: %w", errors.Join(context.Canceled, cleanup)), false},
		{cleanup, false}, {context.DeadlineExceeded, false},
	} {
		if got := controller.IsOnlyCanceled(tc.err); got != tc.want {
			t.Errorf("isOnlyCanceled(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestMalformedSessionRecoveryHint(t *testing.T) {
	isolateProxyJournal(t)
	path := filepath.Join(t.TempDir(), "broken.json")
	const broken = `{"secret":"private",`
	if err := state.Save(path, []byte(broken)); err != nil {
		t.Fatal(err)
	}
	cfg := options{loginMode: "qr", Options: controller.Options{Gateway: "127.0.0.1:443", SOCKSAddr: "127.0.0.1:0", HTTPAddr: "127.0.0.1:0", StateFile: path}}
	err := run(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "--state-file") || strings.Contains(err.Error(), "private") {
		t.Fatalf("session recovery: %v", err)
	}
	if data, err := state.Load(path); err != nil || string(data) != broken {
		t.Fatal("original session was changed")
	}
}

func TestDirectQRContinuesPastPendingDesktopRecovery(t *testing.T) {
	path := brokenProxyJournal(t)
	for _, key := range []string{"XDG_CURRENT_DESKTOP", "WAYLAND_DISPLAY", "DISPLAY"} {
		t.Setenv(key, "")
	}
	cfg := options{loginMode: "qr", Options: controller.Options{Mode: controller.ModeManual, StateFile: t.TempDir()}}
	if err := run(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "load session state") {
		t.Fatalf("direct QR did not reach session load: %v", err)
	}
	if got, err := state.Load(path); err != nil || string(got) != "broken journal" {
		t.Fatalf("journal changed: %s, %v", got, err)
	}
}

func TestSharingRequiresOptIn(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:1080", ":1080", "[::]:1080", "192.0.2.1:1080", "proxy.example:1080"} {
		for _, flag := range []string{"--http-bind", "--socks-bind"} {
			args := []string{flag, addr, "--state-file", "test.json"}
			if _, err := parseOptions(args, io.Discard); err == nil {
				t.Errorf("allowed %s %s", flag, addr)
			}
			if _, err := parseOptions(append(args, "--allow-lan"), io.Discard); err != nil {
				t.Errorf("explicit sharing: %v", err)
			}
		}
	}
	for _, addr := range []string{"127.0.0.2:1080", "[::1]:1080", "localhost:1080"} {
		if _, err := parseOptions([]string{"--http-bind", addr, "--state-file", "test.json"}, io.Discard); err != nil {
			t.Error(err)
		}
	}
}

func TestDiagnosticResult(t *testing.T) {
	private := errors.New("192.0.2.1 private account")
	if got := diagnosticResult(errors.Join(controller.ErrSystemProxyRestore, private)); got != "proxy-restore-failed" {
		t.Fatal(got)
	}
	if got := diagnosticResult(private); got != "failed" {
		t.Fatal(got)
	}
	if got := diagnosticResult(context.Canceled); got != "stopped" {
		t.Fatal(got)
	}
}
