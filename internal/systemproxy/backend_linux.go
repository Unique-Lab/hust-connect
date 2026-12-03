//go:build !android

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func platformBackend() (backend, error) {
	desktop := os.Getenv("XDG_CURRENT_DESKTOP")
	if desktop == "" {
		desktop = os.Getenv("XDG_SESSION_DESKTOP")
	}
	for _, name := range strings.Split(desktop, ":") {
		switch strings.ToLower(name) {
		case "kde", "plasma", "plasmawayland", "plasmax11":
			if version := os.Getenv("KDE_SESSION_VERSION"); version != "" && version != "6" {
				return nil, fmt.Errorf("%w: KDE Plasma 6 is required", ErrUnavailable)
			}
			for _, command := range []string{"kreadconfig6", "kwriteconfig6", "gdbus"} {
				if _, err := exec.LookPath(command); err != nil {
					return nil, fmt.Errorf("%w: KDE requires %s", ErrUnavailable, command)
				}
			}
			dir, err := os.UserConfigDir()
			if err != nil {
				return nil, err
			}
			return kdeProxy{file: filepath.Join(dir, "kioslaverc")}, nil
		case "gnome":
			if _, err := exec.LookPath("gsettings"); err != nil {
				return nil, fmt.Errorf("%w: GNOME requires gsettings", ErrUnavailable)
			}
			if command, err := exec.LookPath("gjs"); err == nil {
				return gnomeProxy{command: command, script: gnomeReadJS}, nil
			}
			if command, err := exec.LookPath("python3"); err == nil {
				return gnomeProxy{command: command, script: gnomeReadPython}, nil
			}
			return nil, fmt.Errorf("%w: GNOME requires gjs or Python 3 with PyGObject", ErrUnavailable)
		}
	}
	return nil, fmt.Errorf("%w: supported Linux desktops are KDE Plasma 6 and GNOME", ErrUnavailable)
}

type kdeProxy struct {
	file string
}

func (b kdeProxy) ID() string { return "kde:" + b.file }

// The bypass list can change without taking ownership of the proxy endpoints.
func (kdeProxy) preserveExternalChange(key string) bool { return key == "NoProxyFor" }

func (kdeProxy) Plan(host, port string) []setting {
	address := "http://" + net.JoinHostPort(host, port)
	return []setting{
		{"NoProxyFor", value{true, "localhost,127.0.0.0/8,::1"}},
		{"ReversedException", value{true, "false"}},
		{"ftpProxy", value{true, ""}},
		{"socksProxy", value{true, ""}},
		{"httpProxy", value{true, address}},
		{"httpsProxy", value{true, address}},
		{"ProxyType", value{true, "1"}},
	}
}

func (b kdeProxy) Read(ctx context.Context, key string) (value, error) {
	const missing = "__hust_connect_unset__"
	args := []string{"--file", b.file, "--group", "Proxy Settings", "--key", key}
	text, err := linuxProxyCommand(ctx, "kreadconfig6", append(args, "--default", missing)...)
	if err != nil {
		return value{}, err
	}
	if text == missing {
		// An explicitly stored value may equal the first default.
		text, err = linuxProxyCommand(ctx, "kreadconfig6", append(args, "--default", "")...)
		if err != nil || text == "" {
			return value{}, err
		}
	}
	switch key {
	case "httpProxy", "httpsProxy", "ftpProxy", "socksProxy":
		if strings.Contains(text, "@") {
			return value{}, fmt.Errorf("existing %s contains proxy credentials", key)
		}
	}
	return value{Present: true, Text: text}, nil
}

func (b kdeProxy) Write(ctx context.Context, key string, next value) error {
	args := []string{"--file", b.file, "--group", "Proxy Settings", "--key", key}
	if !next.Present {
		_, err := linuxProxyCommand(ctx, "kwriteconfig6", append(args, "--delete")...)
		return err
	}
	if _, err := linuxProxyCommand(ctx, "kwriteconfig6", append(args, "--", next.Text)...); err != nil {
		return err
	}
	// The relative filename reads through administrator defaults and locks.
	effective, err := linuxProxyCommand(ctx, "kreadconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", key)
	if err == nil && effective != next.Text {
		return fmt.Errorf("KDE did not apply %s", key)
	}
	return err
}

func (kdeProxy) Notify(ctx context.Context) error {
	_, err := linuxProxyCommand(ctx, "gdbus", "emit", "--session", "--object-path", "/KIO/Scheduler",
		"--signal", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "''")
	return err
}

// The gsettings CLI reads the effective value, including defaults. Gio is
// needed to tell whether the user actually stored a value.
const gnomeReadJS = `
const {Gio} = imports.gi;
const settings = new Gio.Settings({schema_id: ARGV[0]});
if (!settings.is_writable(ARGV[1])) throw new Error("Proxy setting is locked");
const value = settings.get_user_value(ARGV[1]);
if (value !== null) print(value.print(true));
`

const gnomeReadPython = `
import sys
from gi.repository import Gio
settings = Gio.Settings.new(sys.argv[1])
if not settings.is_writable(sys.argv[2]):
    sys.exit(2)
value = settings.get_user_value(sys.argv[2])
if value is not None:
    print(value.print_(True))
`

type gnomeProxy struct {
	command string
	script  string
}

func (gnomeProxy) ID() string {
	config, _ := os.UserConfigDir()
	return strings.Join([]string{"gnome", config, os.Getenv("DCONF_PROFILE"), os.Getenv("GSETTINGS_BACKEND")}, ":")
}

func (gnomeProxy) Plan(host, port string) []setting {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	hostname := "'" + host + "'"
	return []setting{
		{"http/use-authentication", value{true, "false"}},
		{"use-same-proxy", value{true, "false"}},
		{"ignore-hosts", value{true, "['localhost', '127.0.0.0/8', '::1']"}},
		{"ftp/host", value{true, "''"}},
		{"socks/host", value{true, "''"}},
		{"http/host", value{true, hostname}},
		{"http/port", value{true, port}},
		{"https/host", value{true, hostname}},
		{"https/port", value{true, port}},
		{"mode", value{true, "'manual'"}},
	}
}

func gnomeKey(key string) (schema, name string) {
	schema = "org.gnome.system.proxy"
	if child, name, ok := strings.Cut(key, "/"); ok {
		return schema + "." + child, name
	}
	return schema, key
}

func (b gnomeProxy) Read(ctx context.Context, key string) (value, error) {
	schema, name := gnomeKey(key)
	args := []string{"-c", b.script}
	if b.script == gnomeReadJS {
		args = append(args, "--")
	}
	text, err := linuxProxyCommand(ctx, b.command, append(args, schema, name)...)
	if err != nil {
		return value{}, fmt.Errorf("read GNOME %s with gjs or Python 3 with PyGObject: %w", key, err)
	}
	if name == "host" && strings.Contains(text, "@") {
		return value{}, fmt.Errorf("existing %s contains proxy credentials", key)
	}
	return value{Present: text != "", Text: text}, nil
}

func (gnomeProxy) Write(ctx context.Context, key string, next value) error {
	schema, name := gnomeKey(key)
	if !next.Present {
		_, err := linuxProxyCommand(ctx, "gsettings", "reset", schema, name)
		return err
	}
	_, err := linuxProxyCommand(ctx, "gsettings", "set", schema, name, next.Text)
	return err
}

func (gnomeProxy) Notify(context.Context) error { return nil }

func linuxProxyCommand(ctx context.Context, command string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, command, args...).Output()
	if err != nil {
		// Command output may include existing proxy settings.
		return "", fmt.Errorf("%s: %w", filepath.Base(command), err)
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}
