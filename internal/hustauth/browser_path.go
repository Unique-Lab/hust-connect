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
	"strings"
)

// ErrBrowserUnavailable indicates that the selected browser could not be located.
var ErrBrowserUnavailable = errors.New("Edge, Chrome or Chromium was not found")

// ErrBrowserUnsupported indicates a browser outside the supported login flow.
var ErrBrowserUnsupported = errors.New("unsupported browser; use Edge, Chrome or Chromium")

// ResolveBrowserExecutable validates a selected browser or detects one for an empty path.
func ResolveBrowserExecutable(path string) (string, error) {
	if path == "" {
		name, exe := DetectBrowser()
		if exe != "" {
			return exe, nil
		}
		if name != "" {
			return "", ErrBrowserUnsupported
		}
		return "", ErrBrowserUnavailable
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: browser executable must be an absolute path", ErrBrowserUnavailable)
	}
	path, err := exec.LookPath(path)
	if err != nil {
		return "", fmt.Errorf("%w: check that the selected browser executable exists and can be run", ErrBrowserUnavailable)
	}
	switch strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe") {
	case "chrome", "google chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
		"msedge", "microsoft edge", "microsoft-edge", "microsoft-edge-stable":
		return path, nil
	default:
		return "", ErrBrowserUnsupported
	}
}

func findOAuth2Browser() string {
	_, path := DetectBrowser()
	return path
}

// DetectBrowser returns the preferred browser name and its executable.
// Firefox and Safari can be identified but cannot run the CDP login flow.
func DetectBrowser() (name, path string) {
	for _, browser := range browserCandidates() {
		for _, candidate := range browser.paths {
			exe, err := exec.LookPath(candidate)
			if err != nil || !filepath.IsAbs(exe) {
				continue
			}
			if browser.name == "Firefox" || browser.name == "Safari" {
				return browser.name, ""
			}
			return browser.name, exe
		}
	}
	return "", ""
}

type browserCandidate struct {
	name  string
	paths []string
}

func browserCandidates() []browserCandidate {
	switch runtime.GOOS {
	case "darwin":
		apps := func(bundle, exe string) []string {
			rel := filepath.Join("Applications", bundle+".app", "Contents", "MacOS", exe)
			paths := []string{"/" + rel}
			if home, err := os.UserHomeDir(); err == nil {
				paths = append(paths, filepath.Join(home, rel))
			}
			return paths
		}
		return []browserCandidate{
			{"Edge", apps("Microsoft Edge", "Microsoft Edge")},
			{"Chrome", apps("Google Chrome", "Google Chrome")},
			{"Chromium", apps("Chromium", "Chromium")},
			{"Firefox", apps("Firefox", "firefox")},
			{"Safari", apps("Safari", "Safari")},
		}
	case "windows":
		installed := func(rel string) []string {
			var paths []string
			for _, env := range []string{"ProgramW6432", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
				if dir := os.Getenv(env); filepath.IsAbs(dir) {
					paths = append(paths, filepath.Join(dir, rel))
				}
			}
			return append(paths, filepath.Base(rel))
		}
		return []browserCandidate{
			{"Edge", installed("Microsoft/Edge/Application/msedge.exe")},
			{"Chrome", installed("Google/Chrome/Application/chrome.exe")},
			{"Chromium", installed("Chromium/Application/chrome.exe")},
			{"Firefox", installed("Mozilla Firefox/firefox.exe")},
		}
	default:
		return []browserCandidate{
			{"Edge", []string{"microsoft-edge", "microsoft-edge-stable", "msedge"}},
			{"Chrome", []string{"google-chrome", "google-chrome-stable"}},
			{"Chromium", []string{"chromium", "chromium-browser"}},
			{"Firefox", []string{"firefox", "firefox-esr"}},
		}
	}
}
