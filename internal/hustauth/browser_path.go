// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// ErrBrowserUnavailable indicates that the selected browser could not be located.
var ErrBrowserUnavailable = errors.New("Chrome or Chromium was not found")

func resolveBrowserExecutable(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: browser executable must be an absolute path", ErrBrowserUnavailable)
	}
	path, err := exec.LookPath(path)
	if err != nil {
		return "", fmt.Errorf("%w: check that the selected browser executable exists and can be run", ErrBrowserUnavailable)
	}
	return path, nil
}

func findOAuth2Browser() string {
	for _, candidate := range browserCandidates() {
		if path, err := exec.LookPath(candidate); err == nil && filepath.IsAbs(path) {
			return path
		}
	}
	return ""
}

func browserCandidates() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	case "windows":
		var candidates []string
		for _, env := range []string{"ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			if dir := os.Getenv(env); filepath.IsAbs(dir) {
				candidates = append(candidates, filepath.Join(dir, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(dir, "Chromium", "Application", "chrome.exe"))
			}
		}
		return append(candidates, "chrome.exe")
	default:
		return []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}
	}
}
