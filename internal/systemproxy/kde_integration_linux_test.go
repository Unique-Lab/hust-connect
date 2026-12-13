//go:build !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Run in a private D-Bus session to keep the user's desktop outside the test.
func TestKDEBrowserSystemProxy(t *testing.T) {
	if os.Getenv("HUST_CONNECT_TEST_SYSTEM_PROXY") != "1" {
		t.Skip("set HUST_CONNECT_TEST_SYSTEM_PROXY=1 inside dbus-run-session")
	}
	if addr := os.Getenv("HUST_CONNECT_TEST_PROXY_CHILD"); addr != "" {
		endpoint, err := ValidateEndpoint(addr)
		if err != nil {
			t.Fatal(err)
		}
		txn, err := Prepare(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer txn.Close()
		if err := txn.Apply(t.Context(), endpoint); err != nil {
			t.Fatal(err)
		}
		fmt.Println("PROXY_READY")
		// The parent kills this process without giving its defers a chance to run.
		<-time.After(30 * time.Second)
		return
	}
	for _, cmd := range []string{"kreadconfig6", "kwriteconfig6", "gdbus", "google-chrome"} {
		if _, err := exec.LookPath(cmd); err != nil {
			t.Skipf("%s is required", cmd)
		}
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_CONFIG_DIRS", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("KDE_SESSION_VERSION", "6")
	for _, key := range []string{"http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} {
		t.Setenv(key, "")
	}
	const marker = "hust-connect-system-proxy-fixture"
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Hostname() != "browser-proxy-fixture.invalid" || r.URL.Path != "/test" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprintln(w, marker)
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestKDEBrowserSystemProxy$")
	child.Env = append(os.Environ(), "HUST_CONNECT_TEST_PROXY_CHILD="+proxy.Listener.Addr().String())
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
		recoveryCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := Recover(recoveryCtx); err != nil {
			t.Errorf("recover test proxy: %v", err)
		}
	})
	ready := bufio.NewScanner(stdout)
	if !ready.Scan() || ready.Text() != "PROXY_READY" {
		// A failed child prints the test header before its assertion.
		for ready.Scan() {
			if strings.Contains(ready.Text(), "kde_integration_linux_test.go:") {
				t.Log(ready.Text())
			}
		}
		t.Fatalf("proxy process did not become ready: %v", ready.Err())
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if err := Recover(ctx); !errors.Is(err, ErrActive) {
		t.Fatalf("recovery while the proxy process is live returned %v", err)
	}
	browser := exec.CommandContext(ctx, "google-chrome", "--headless", "--dump-dom", "--disable-background-networking", "--no-first-run", "--password-store=basic", "--disable-features=HttpsUpgrades",
		"--user-data-dir="+t.TempDir(), "--host-resolver-rules=MAP browser-proxy-fixture.invalid ~NOTFOUND", "http://browser-proxy-fixture.invalid/test")
	out, err := browser.Output()
	if err != nil || !strings.Contains(string(out), marker) {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			for line := range strings.SplitSeq(string(exit.Stderr), "\n") {
				if strings.Contains(line, "FATAL:") || strings.Contains(line, "error while loading shared libraries") {
					t.Log(line)
				}
			}
		}
		t.Fatalf("Chromium did not reach the fixture through KDE system proxy (proxy received %d requests): %v", requests.Load(), err)
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("proxy process exited without being killed")
	}
	if err := Recover(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := platformBackend()
	if err != nil {
		t.Fatal(err)
	}
	if v, err := b.Read(ctx, "ProxyType"); err != nil || v.Present {
		t.Fatalf("proxy mode remained configured after crash recovery: %v", err)
	}
}
