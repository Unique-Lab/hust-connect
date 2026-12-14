// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/state"
)

type preferences struct {
	Login      string          `json:"login-mode"`
	Browser    string          `json:"browser-executable"`
	Mode       controller.Mode `json:"network-mode"`
	Appearance string          `json:"appearance"`
	path       string
	broken     []byte
}

func defaultPreferences(path string) preferences {
	return preferences{path: path, Login: "browser", Mode: controller.ModeManual, Appearance: "system"}
}

func loadPreferences() (preferences, bool, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return defaultPreferences(""), false, err
	}
	legacy := root
	if runtime.GOOS == "darwin" {
		legacy = filepath.Join(filepath.Dir(root), "Preferences")
	}
	return readPreferences(filepath.Join(root, "hust-connect", "desktop.json"), filepath.Join(legacy, "fyne"))
}

func readPreferences(path, legacy string) (preferences, bool, error) {
	p := defaultPreferences(path)
	data, err := os.ReadFile(path)
	if err == nil {
		if json.Unmarshal(data, &p) != nil {
			// Unmarshal may already have applied some fields before failing.
			p = defaultPreferences(path)
			p.broken = data
			return p, false, errors.New("Cannot read desktop settings. Check desktop.json.")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return defaultPreferences(""), false, err
	}
	imported := false
	if err != nil {
		for _, id := range []string{"io.github.uniquelab.hust-connect", "io.github.hikaede.hust-connect"} {
			old, e := os.ReadFile(filepath.Join(legacy, id, "preferences.json"))
			if errors.Is(e, os.ErrNotExist) {
				continue
			}
			if e != nil {
				return p, false, e
			}
			if json.Unmarshal(old, &p) != nil {
				return defaultPreferences(path), false, errors.New("Cannot import desktop preferences. Check preferences.json.")
			}
			imported = true
			break
		}
	}
	if p.Login != "qr" {
		p.Login = "browser"
	}
	if !filepath.IsAbs(p.Browser) || strings.ContainsRune(p.Browser, 0) {
		p.Browser = ""
	}
	if !slices.Contains(desktopModes(), p.Mode) {
		p.Mode = controller.ModeManual
	}
	if p.Appearance != "light" && p.Appearance != "dark" {
		p.Appearance = "system"
	}
	if imported {
		if err := p.save(); err != nil {
			return defaultPreferences(path), false, err
		}
	}
	return p, imported, nil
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
		w.page.Set("")
		w.showIssue("Could not save desktop settings.")
		return false
	}
	w.prefs = p
	return true
}
