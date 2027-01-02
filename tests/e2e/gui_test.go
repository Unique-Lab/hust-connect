// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e && x11lab

package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGUI(t *testing.T) {
	l := newLab(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	win := launchGUI(t, ctx, l)

	win.waitColor(false)
	win.click()
	if !l.events.wait(ctx, "gui", "pending") {
		t.Fatal("GUI never began authentication")
	}
	win.click()
	if !l.events.wait(ctx, "gui", "cancel") {
		t.Fatal("cancel did not terminate authentication")
	}
	win.waitIdle()
	win.click()
	if !l.events.wait(ctx, "node", "probe") {
		t.Fatal("GUI never established session")
	}
	win.waitColor(true)
	win.browse()
	win.click()
	win.waitIdle()
	win.quit()
	assertFree(t, "127.0.0.1:1080", "127.0.0.1:1081")
	if l.dns.count("vpn1.hust.edu.cn") == 0 || l.events.count("gateway", "unexpected") != 0 || l.events.count("gateway", "resume") != 2 || l.events.count("node", "node_error") != 0 || l.events.count("node", "tcp") == 0 || l.events.count("service", "hit") == 0 {
		t.Fatal("unexpected GUI routing")
	}
}

func (w *guiWindow) waitIdle() {
	w.waitColor(false)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:1081", 100*time.Millisecond)
		if err != nil {
			break
		}
		c.Close()
		select {
		case <-w.ctx.Done():
			w.t.Fatal("GUI listener still active")
		case <-time.After(25 * time.Millisecond):
		}
	}
}

type guiWindow struct {
	*lab
	t    *testing.T
	ctx  context.Context
	id   string
	done chan error
}

func launchGUI(t *testing.T, ctx context.Context, l *lab) *guiWindow {
	const host = "vpn1.hust.edu.cn"
	l.dns.answer(host, netip.MustParseAddr("127.0.0.1"))
	l.cert, l.ca = issueNamedCertificate(t, l.dir, []string{host})
	n := gatewayNode(t, l)
	g := &gateway{addr: host, node: n.Addr, sid: l.sid, events: l.events}
	var first atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/controller/v1/user/clientResource" && first.CompareAndSwap(false, true) {
			if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 4096)); err != nil {
				t.Error(err)
				return
			}
			l.events.add("gui", "pending", "", "ok")
			select {
			case <-r.Context().Done():
				l.events.add("gui", "cancel", "", "ok")
			case <-ctx.Done():
			}
			return
		}
		g.ServeHTTP(w, r)
	}))
	srv.Listener.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{l.cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	dir := filepath.Join(l.dir, "hust-connect")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g.seed(t, filepath.Join(dir, "client-data.json"))
	// Xvfb has no desktop proxy service. Chrome uses the local proxy directly.
	configDir := filepath.Join(l.dir, ".config", "hust-connect")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "desktop.json"), []byte(`{"network-mode":"manual"}`), 0600); err != nil {
		t.Fatal(err)
	}
	xvfb := exec.CommandContext(ctx, "/Xvfb", "-displayfd", "1", "-screen", "0", "1280x960x24", "-nolisten", "tcp")
	out, err := xvfb.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = xvfb.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { xvfb.Process.Kill(); xvfb.Wait() })
	number, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal("Xvfb failed", err)
	}
	l.env = []string{"DISPLAY=:" + strings.TrimSpace(number), "HOME=" + l.dir, "XDG_STATE_HOME=" + l.dir, "XDG_RUNTIME_DIR=" + l.dir, "PATH=/usr/bin:/bin", "GDK_BACKEND=x11", "GDK_SCALE=1", "LIBGL_ALWAYS_SOFTWARE=1", "SSL_CERT_FILE=" + l.ca}
	gui := exec.CommandContext(ctx, "/gui", "--tunnel-server-name=127.0.0.1")
	gui.Env = l.env
	if err := gui.Start(); err != nil {
		t.Fatal(err)
	}
	win := &guiWindow{lab: l, t: t, ctx: ctx, done: make(chan error, 1)}
	go func() { win.done <- gui.Wait(); close(win.done) }()
	t.Cleanup(func() { gui.Process.Kill(); <-win.done })
	win.id = strings.TrimSpace(win.run("/tools/xdotool", "search", "--sync", "--onlyvisible", "--limit", "1", "--name", "^HUST Connect$"))
	win.run("/tools/xdotool", "windowfocus", win.id)
	return win
}

func (w *guiWindow) run(tool string, args ...string) string {
	w.t.Helper()
	cmd := exec.CommandContext(w.ctx, tool, args...)
	cmd.Env = append(w.env, "LD_LIBRARY_PATH=/tools")
	out, err := cmd.Output()
	if err != nil {
		w.t.Fatalf("GUI tool %s failed: %v", tool, err)
	}
	return string(out)
}

func (w *guiWindow) click() {
	geometry := w.run("/tools/xdotool", "getwindowgeometry", "--shell", w.id)

	var width int
	for line := range strings.SplitSeq(geometry, "\n") {
		if strings.HasPrefix(line, "WIDTH=") {
			fmt.Sscanf(line, "WIDTH=%d", &width)
		}
	}
	if width < 300 {
		w.t.Fatal("unexpected window dimensions")
	}
	w.run("/tools/xdotool", "mousemove", "--window", w.id, strconv.Itoa(width/2), strconv.Itoa(width*(69+164)/352), "click", "1", "mousemove", "0", "0")
}

func (w *guiWindow) waitColor(active bool) {
	// Inspect only this private display. The orange thumb is left when
	// idle, centered during transitions and right when connected.
	for {
		pixels := []byte(w.run("/tools/import", "-window", w.id, "-resize", "352x444!", "-depth", "8", "rgb:-"))
		if len(pixels) != 352*444*3 {
			w.t.Fatalf("unexpected RGB size %d", len(pixels))
		}
		left, right, green := 0, 0, 0
		for i := 0; i+2 < len(pixels); i += 3 {
			r, g, b := int(pixels[i]), int(pixels[i+1]), int(pixels[i+2])
			if g > r+50 && g > b+50 {
				green++
			}
			if r > 210 && g < 165 && b < 100 {
				x := i / 3 % 352
				if x < 140 {
					left++
				}
				if x > 212 {
					right++
				}
			}
		}
		if active && green > 20 && right > 1000 && left < 50 || !active && green < 20 && left > 1000 && right < 50 {
			w.events.add("gui", "active", "", strconv.FormatBool(active))
			return
		}
		select {
		case <-w.ctx.Done():
			w.t.Fatalf("unexpected GUI state: left %d right %d green %d", left, right, green)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (w *guiWindow) browse() {
	body := w.run("google-chrome", "--headless", "--disable-gpu", "--disable-background-networking", "--disable-features=HttpsUpgrades", "--no-first-run", "--password-store=basic", "--dump-dom", "--user-data-dir="+w.t.TempDir(), "--proxy-server=http://127.0.0.1:1081", portal+"/gui")
	if !strings.Contains(body, "campus:/gui") {
		w.t.Fatal("GUI connection cannot serve Chrome")
	}
}

func (w *guiWindow) quit() {
	w.run("/tools/xdotool", "key", "ctrl+q")
	select {
	case err := <-w.done:
		if err != nil {
			w.t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		w.t.Fatal("GUI did not quit")
	}
}
