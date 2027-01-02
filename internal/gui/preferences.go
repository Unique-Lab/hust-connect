// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/state"
)

const (
	defaultHTTPPort  = 1081
	defaultSOCKSPort = 1080
)

type preferences struct {
	Login         string          `json:"login-mode"`
	Browser       string          `json:"browser-executable"`
	Mode          controller.Mode `json:"network-mode"`
	Appearance    string          `json:"appearance"`
	HTTPPort      int             `json:"http-port,omitempty"`
	SOCKSPort     int             `json:"socks-port,omitempty"`
	UpstreamProxy string          `json:"upstream-proxy,omitempty"`
	path          string
	broken        []byte
}

func (p preferences) httpPort() int {
	if p.HTTPPort >= 1 && p.HTTPPort <= 65535 {
		return p.HTTPPort
	}
	return defaultHTTPPort
}

func (p preferences) socksPort() int {
	if p.SOCKSPort >= 1 && p.SOCKSPort <= 65535 {
		return p.SOCKSPort
	}
	return defaultSOCKSPort
}

func (p preferences) httpAddr() string {
	return fmt.Sprintf("127.0.0.1:%d", p.httpPort())
}

func (p preferences) socksAddr() string {
	return fmt.Sprintf("127.0.0.1:%d", p.socksPort())
}

func defaultPreferences(path string) preferences {
	return preferences{path: path, Login: "qr", Mode: controller.ModeSystemProxy, Appearance: "system", HTTPPort: defaultHTTPPort, SOCKSPort: defaultSOCKSPort}
}

func loadPreferences() (preferences, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return defaultPreferences(""), err
	}
	return readPreferences(filepath.Join(root, "hust-connect", "desktop.json"))
}

func readPreferences(path string) (preferences, error) {
	p := defaultPreferences(path)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return defaultPreferences(""), err
	}
	if err := json.Unmarshal(data, &p); err != nil {
		// Unmarshal may already have applied some fields before failing.
		p = defaultPreferences(path)
		p.broken = data
		return p, err
	}
	if p.Login != "browser" {
		p.Login = "qr"
	}
	if !slices.Contains(desktopModes(), p.Mode) {
		p.Mode = controller.ModeManual
	}
	if p.Appearance != "light" && p.Appearance != "dark" {
		p.Appearance = "system"
	}
	p.HTTPPort = p.httpPort()
	p.SOCKSPort = p.socksPort()
	if p.HTTPPort == p.SOCKSPort {
		p.HTTPPort = defaultHTTPPort
		p.SOCKSPort = defaultSOCKSPort
	}
	p.UpstreamProxy = strings.TrimSpace(p.UpstreamProxy)
	return p, nil
}

func (p *preferences) save() error {
	if p.path == "" {
		return errors.New("desktop settings unavailable")
	}
	// Leave the original untouched until the user explicitly saves settings.
	if p.broken != nil {
		f, err := os.CreateTemp(filepath.Dir(p.path), filepath.Base(p.path)+".broken-*")
		if err != nil {
			return err
		}
		_, err = f.Write(p.broken)
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			_ = os.Remove(f.Name())
			return err
		}
		p.broken = nil
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return state.Save(p.path, data)
}

func (w *sessionWindow) save(p preferences) bool {
	if err := p.save(); err != nil {
		w.saveError.Set("无法保存设置，请检查文件权限")
		return false
	}
	w.prefs = p
	return true
}
