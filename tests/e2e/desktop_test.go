// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLISystemProxy(t *testing.T) {
	if os.Getenv("HUST_CONNECT_E2E_DESKTOP") != "1" {
		t.Skip("dedicated Linux desktop suite")
	}
	for _, desktop := range []string{"KDE", "GNOME"} {
		t.Run(desktop, func(t *testing.T) {
			for _, action := range []string{"normal", "crash", "edit"} {
				t.Run(action, func(t *testing.T) {
					l := newLab(t)
					d := newDesktop(t, l, desktop)
					before := d.snapshot(t)
					s := setup(t, l, false, campusHandler(l))
					p := l.start(t, s.g.addr, "--mode=system-proxy")
					p.ready(t)
					if d.snapshot(t) == before {
						t.Fatal("system proxy unchanged")
					}
					d.browse(t)
					d.recover(t, false)
					switch action {
					case "normal":
						s.stop(t, p)
					case "crash":
						if err := p.cmd.Process.Kill(); err != nil {
							t.Fatal(err)
						}
						p.await(t)
						d.recover(t, true)
					case "edit":
						d.editBypass(t)
						s.stop(t, p)
						if !d.keptEdit(t, before) {
							t.Fatal("bypass edit overwritten or proxy not restored")
						}
						return
					}
					if d.snapshot(t) != before {
						t.Fatal("settings not restored")
					}
				})
			}
		})
	}
}

type desktopSession struct {
	*lab
	name string
}

func newDesktop(t *testing.T, l *lab, name string) *desktopSession {
	d := &desktopSession{l, name}
	l.env = []string{"HOME=" + l.dir, "XDG_CONFIG_HOME=" + l.dir, "XDG_CONFIG_DIRS=" + l.dir, "XDG_STATE_HOME=" + l.dir, "XDG_CACHE_HOME=" + l.dir, "XDG_RUNTIME_DIR=" + l.dir, "PATH=/usr/bin:/bin", "XDG_CURRENT_DESKTOP=" + name, "KDE_SESSION_VERSION=6"}
	if name == "GNOME" {
		l.env = append(l.env, "GSETTINGS_BACKEND=keyfile")
	}
	bus := exec.CommandContext(t.Context(), "dbus-daemon", "--session", "--nofork", "--print-address=1")
	bus.Env = l.env
	out, err := bus.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bus.Process.Kill(); bus.Wait() })
	address, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || !strings.HasPrefix(address, "unix:") {
		t.Fatal("no private D-Bus", err)
	}
	l.env = append(l.env, "DBUS_SESSION_BUS_ADDRESS="+strings.TrimSpace(address))
	return d
}

func (d *desktopSession) run(t *testing.T, tool string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = d.env
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s failed: %v", tool, err)
	}
	return strings.TrimSpace(string(b))
}

func (d *desktopSession) recover(t *testing.T, ok bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binaryPath(t), "--recover-system-proxy", "--diagnostics")
	cmd.Env = d.env
	b, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ok {
		if err != nil || !strings.Contains(string(b), "proxy_recovery=ok") {
			t.Fatal("recovery failed", err)
		}
	} else if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(b), "another hust-connect process owns") {
		t.Fatal("live proxy ownership not enforced")
	}
}

func (d *desktopSession) browse(t *testing.T) {
	body := d.run(t, "google-chrome", "--headless", "--disable-gpu", "--disable-background-networking", "--disable-features=HttpsUpgrades", "--no-first-run", "--password-store=basic", "--dump-dom", "--user-data-dir="+t.TempDir(), "--host-resolver-rules=MAP portal.campus.test ~NOTFOUND", portal+"/desktop")
	if !strings.Contains(body, "campus:/desktop") || d.events.count("service", "hit") == 0 || d.events.count("node", "tcp") == 0 {
		t.Fatal("Chrome did not reach the campus service via system proxy")
	}
}

func (d *desktopSession) editBypass(t *testing.T) {
	if d.name == "KDE" {
		d.run(t, "kwriteconfig6", "--file", filepath.Join(d.dir, "kioslaverc"), "--group", "Proxy Settings", "--key", "NoProxyFor", "custom.test")
	} else {
		d.run(t, "gsettings", "set", "org.gnome.system.proxy", "ignore-hosts", "['custom.test']")
	}
}

type proxySnapshot struct{ settings, bypass string }

func (d *desktopSession) snapshot(t *testing.T) proxySnapshot {
	var s proxySnapshot
	if d.name == "KDE" {
		for _, key := range []string{"NoProxyFor", "ReversedException", "ftpProxy", "socksProxy", "httpProxy", "httpsProxy", "ProxyType"} {
			value := d.run(t, "kreadconfig6", "--file", filepath.Join(d.dir, "kioslaverc"), "--group", "Proxy Settings", "--key", key, "--default", "<absent>")
			if key == "NoProxyFor" {
				s.bypass = value
			} else {
				s.settings += key + "=" + value + "\n"
			}
		}
	} else {
		for line := range strings.SplitSeq(d.run(t, "python3", "-c", gnomeSnapshot), "\n") {
			if strings.HasPrefix(line, "ignore-hosts=") {
				s.bypass = strings.TrimPrefix(line, "ignore-hosts=")
			} else if line != "" && !strings.HasPrefix(line, "[") {
				s.settings += line + "\n"
			}
		}
	}
	return s
}

func (d *desktopSession) keptEdit(t *testing.T, before proxySnapshot) bool {
	after := d.snapshot(t)
	return before.settings == after.settings && (after.bypass == "custom.test" || after.bypass == "['custom.test']")
}

// Gio distinguishes unset keys from explicitly stored empty values.
const gnomeSnapshot = `
from gi.repository import Gio
for suffix in ['', '.http', '.https', '.socks', '.ftp']:
    settings = Gio.Settings.new('org.gnome.system.proxy' + suffix)
    for key in sorted(settings.props.settings_schema.list_keys()):
        value = settings.get_user_value(key)
        if value is not None:
            print(suffix + key + '=' + value.print_(True))
`
