// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package gui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"fyne.io/fyne/v2"
	"github.com/Unique-Lab/hust-connect/internal/controller"
)

// Import only known desktop preferences. The session file did not move.
func importPreferences(p fyne.Preferences, path string) bool {
	const migrated = "imported-hikaede-preferences"
	if p.Bool(migrated) {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var old map[string]any
	if json.Unmarshal(data, &old) != nil {
		return false
	}
	changed := false
	for _, k := range []string{loginKey, browserKey, networkModeKey} {
		v, ok := old[k].(string)
		if !ok || p.StringWithFallback(k, "\x00") != "\x00" {
			continue
		}
		switch k {
		case loginKey:
			if v != "qr" && v != "browser" {
				continue
			}
		case browserKey:
			if !filepath.IsAbs(v) || strings.ContainsRune(v, 0) {
				continue
			}
		case networkModeKey:
			if !slices.Contains(desktopModes(), controller.Mode(v)) {
				continue
			}
		}
		p.SetString(k, v)
		changed = true
	}
	p.SetBool(migrated, true)
	return changed
}
