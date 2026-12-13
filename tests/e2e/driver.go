// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func binaryPath(t *testing.T) string {
	t.Helper()
	path := os.Getenv("HUST_CONNECT_E2E_BINARY")
	info, err := os.Stat(path)
	if !filepath.IsAbs(path) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		t.Fatal("HUST_CONNECT_E2E_BINARY must be an absolute executable file")
	}
	return path
}

func reserve(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func assertFree(t *testing.T, addresses ...string) {
	t.Helper()
	for _, a := range addresses {
		ln, err := net.Listen("tcp4", a)
		if err != nil {
			t.Errorf("listener not released: %v", err)
		} else {
			ln.Close()
		}
	}
}

type process struct {
	untrusted, conflict bool
	failureClass        string
	fallback            bool
	upstreamError       string
	cmd                 *exec.Cmd
	done, connected     chan struct{}
	result              error
	diag                []byte
}

func (p *process) Write(b []byte) (int, error) {
	if len(p.diag)+len(b) <= 8192 {
		p.diag = append(p.diag, b...)
	}
	if bytes.Contains(p.diag, []byte("ready=")) && bytes.Contains(p.diag, []byte(" proxy=")) && bytes.HasSuffix(p.diag, []byte("\n")) {
		select {
		case <-p.connected:
		default:
			p.fallback = !bytes.Contains(p.diag, []byte(" proxy=ok\n"))
			close(p.connected)
		}
	}
	return len(b), nil
}

func (l *lab) start(t *testing.T, gateway string, extra ...string) *process {
	t.Helper()
	for _, addr := range []string{gateway, l.http, l.socks} {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || (host != "127.0.0.1" && (host == "" || host != l.peer || addr != gateway)) || port == "" {
			t.Fatal("unexpected lab address", addr)
		}
	}
	if l.ca == "" || l.state == "" {
		t.Fatal("missing CA or session path")
	}
	args := []string{"--diagnostics", "--mode", "manual", "--gateway", gateway, "--ca-file", l.ca, "--state-file", l.state, "--http-bind", l.http, "--socks-bind", l.socks}
	cmd := exec.Command(binaryPath(t), append(args, extra...)...)
	cmd.Dir = l.dir
	cmd.Env = append([]string{"HOME=" + l.dir, "XDG_CONFIG_HOME=" + l.dir, "XDG_STATE_HOME=" + l.dir, "XDG_CACHE_HOME=" + l.dir, "TMPDIR=" + l.dir, "PATH=/usr/bin:/bin"}, l.env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	p := &process{cmd: cmd, done: make(chan struct{}), connected: make(chan struct{})}
	cmd.Stdout = p
	cmd.Stderr = stderrClassifier{p}
	cmd.WaitDelay = 2 * time.Second
	t.Cleanup(func() {
		if cmd.Process == nil {
			return
		}
		select {
		case <-p.done:
		default:
			t.Error("forced cleanup of running CLI")
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-p.done
		}
		if t.Failed() {
			t.Logf("CLI diagnostics: %.1024s upstream=%q", p.diag, p.upstreamError)
		}
	})
	l.release()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	l.events.add("cli", "start", "", "ok")
	go func() {
		p.result = cmd.Wait()
		l.events.add("cli", "exit", "", strconv.Itoa(cmd.ProcessState.ExitCode()))
		close(p.done)
	}()
	return p
}

func (p *process) ready(t *testing.T) {
	t.Helper()
	select {
	case <-p.connected:
		if p.fallback {
			t.Fatal("unexpected proxy fallback")
		}
	case <-p.done:
		t.Fatalf("CLI exited before ready: %v", p.result)
	case <-time.After(30 * time.Second):
		t.Fatal("CLI readiness timeout")
	}
}

func (p *process) await(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(10 * time.Second):
		t.Fatal("CLI exit timeout")
	}
}

func (p *process) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	p.await(t)
	if p.result != nil {
		t.Fatalf("CLI stop: %v", p.result)
	}
}

func (p *process) failed(t *testing.T) {
	t.Helper()
	p.await(t)
	var exit *exec.ExitError
	if !errors.As(p.result, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(p.diag), "result=failed") {
		t.Fatalf("expected CLI failure, got %v", p.result)
	}
}

func checkVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binaryPath(t), "--version")
	cmd.Env = []string{}
	out, err := cmd.Output()
	if err != nil || !strings.HasPrefix(string(out), "hust-connect ") {
		t.Fatalf("CLI version check failed: %v", err)
	}
}

// Keep only known error classes. stderr may include private authentication data.
type stderrClassifier struct{ p *process }

func (w stderrClassifier) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("ReverseProxy read error")) {
		for _, cause := range []string{"unexpected EOF", "closed network connection", "read: connection reset", "i/o timeout", "bad record MAC", "invalid", "context canceled", "chunked encoding"} {
			if bytes.Contains(b, []byte(cause)) {
				w.p.upstreamError = cause
				break
			}
		}
		if w.p.upstreamError == "" {
			w.p.upstreamError = "unknown"
		}
	}
	if bytes.Contains(b, []byte("unknown authority")) {
		w.p.untrusted = true
	}
	if bytes.Contains(b, []byte("address already in use")) {
		w.p.conflict = true
	}
	switch {
	case bytes.Contains(b, []byte("declined OAuth2 authorization")):
		w.p.failureClass = "deny"
	case bytes.Contains(b, []byte("did not contain one authorization code")):
		w.p.failureClass = "invalid"
	case bytes.Contains(b, []byte("waiting for browser authorization: context deadline exceeded")):
		w.p.failureClass = "timeout"
	case bytes.Contains(b, []byte("No VPN tunnel node passed the probe")):
		w.p.failureClass = "all-down"
	}
	return len(b), nil
}
