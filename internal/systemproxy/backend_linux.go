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

func proxyConfigDir() (string, error) { return os.UserConfigDir() }

func platformBackend() (backend, error) {
	desktop := os.Getenv("XDG_CURRENT_DESKTOP")
	if desktop == "" {
		desktop = os.Getenv("XDG_SESSION_DESKTOP")
	}
	return linuxBackend(desktop)
}

// Only construct a backend from the current user's configuration. Never
// interpret a path from a journal as a target for a command.
func (kdeProxy) recoveryBackend(string) backend {
	b, _ := linuxBackend("GNOME")
	return b
}

func (gnomeProxy) recoveryBackend(string) backend {
	b, _ := linuxBackend("KDE")
	return b
}

func linuxBackend(desktop string) (backend, error) {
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

func (kdeProxy) groupSuperseded(entries []change, current map[string]value) bool {
	proxyType := current["ProxyType"]
	if !proxyType.Present || proxyType.Text != "1" {
		return true
	}
	for _, entry := range entries {
		switch entry.Key {
		case "httpProxy", "httpsProxy":
			if current[entry.Key] == entry.After {
				return false
			}
		}
	}
	return true
}

func (kdeProxy) Plan(host, port string) []change {
	address := "http://" + net.JoinHostPort(host, port)
	return []change{
		set("NoProxyFor", "localhost,127.0.0.0/8,::1"),
		set("ReversedException", "false"),
		set("ftpProxy", ""),
		set("socksProxy", ""),
		set("httpProxy", address),
		set("httpsProxy", address),
		set("ProxyType", "1"),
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

func (b kdeProxy) Write(ctx context.Context, entry change, _ bool) error {
	if err := verify(ctx, b, entry.Key, entry.Before); err != nil {
		return err
	}
	key, next := entry.Key, entry.After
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

func (gnomeProxy) preserveExternalChange(key string) bool { return key == "ignore-hosts" }

func (gnomeProxy) groupSuperseded(entries []change, current map[string]value) bool {
	mode := current["mode"]
	if !mode.Present || mode.Text != "'manual'" {
		return true
	}
	var httpHost, httpPort, httpsHost, httpsPort bool
	for _, entry := range entries {
		switch entry.Key {
		case "http/host":
			httpHost = current[entry.Key] == entry.After
		case "http/port":
			httpPort = current[entry.Key] == entry.After
		case "https/host":
			httpsHost = current[entry.Key] == entry.After
		case "https/port":
			httpsPort = current[entry.Key] == entry.After
		}
	}
	return !(httpHost && httpPort) && !(httpsHost && httpsPort)
}

func (gnomeProxy) Plan(host, port string) []change {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	hostname := "'" + host + "'"
	return []change{
		set("http/use-authentication", "false"),
		set("use-same-proxy", "false"),
		set("ignore-hosts", "['localhost', '127.0.0.0/8', '::1']"),
		set("ftp/host", "''"),
		set("socks/host", "''"),
		set("http/host", hostname),
		set("http/port", port),
		set("https/host", hostname),
		set("https/port", port),
		set("mode", "'manual'"),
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
	text, err := linuxProxyCommand(ctx, b.command, "-c", b.script, schema, name)
	if err != nil {
		return value{}, fmt.Errorf("read GNOME %s with gjs or Python 3 with PyGObject: %w", key, err)
	}
	if name == "host" && strings.Contains(text, "@") {
		return value{}, fmt.Errorf("existing %s contains proxy credentials", key)
	}
	return value{Present: text != "", Text: text}, nil
}

func (b gnomeProxy) Write(ctx context.Context, entry change, _ bool) error {
	if err := verify(ctx, b, entry.Key, entry.Before); err != nil {
		return err
	}
	key, next := entry.Key, entry.After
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
