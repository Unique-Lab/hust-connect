// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func TestParseTUNMode(t *testing.T) {
	opts, err := parseOptions([]string{"--mode", "tun", "--state-file", "test-session.json", "--socks-bind=", "--http-bind="}, io.Discard)
	if controller.DesktopTUNAvailable {
		if err != nil || opts.mode != "tun" {
			t.Fatalf("options = %+v, error = %v", opts, err)
		}
	} else if err == nil {
		t.Fatal("accepted Linux TUN on an unsupported platform")
	}
}

func TestRunWithSavedSession(t *testing.T) {
	if len(os.Args) > 2 && os.Args[2] == "--" {
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		return
	}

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
		"--gateway", gatewayHost, "--ca-file", caPath, "--state-file", statePath,
		"--login", "qr", "--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0")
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
		if got := isOnlyCanceled(tc.err); got != tc.want {
			t.Errorf("isOnlyCanceled(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
