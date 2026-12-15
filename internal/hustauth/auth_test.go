// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"errors"
	"image"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
)

func TestDesktopHandlerUsesSystemProxy(t *testing.T) {
	presentQR := func(context.Context, image.Image) (func(), error) { return nil, nil }
	for _, mode := range []string{"browser", "qr"} {
		h, err := NewDesktopHandler(mode, 0, "", presentQR)
		if err != nil {
			t.Fatal(err)
		}
		login, ok := h.(interface{ UsesSystemProxy() bool })
		if !ok || login.UsesSystemProxy() != (mode == "browser") {
			t.Errorf("unexpected system proxy policy for %s login", mode)
		}
	}
}

func TestDesktopBrowserRejectsInvalidExecutable(t *testing.T) {
	for _, path := range []string{"chrome", filepath.Join(t.TempDir(), "missing-chrome")} {
		h, err := NewDesktopHandler("browser", time.Second, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{})
		if !errors.Is(err, ErrBrowserUnavailable) {
			t.Fatalf("invalid browser override %q returned %v", path, err)
		}
	}
}

func TestHandlerHonorsChallengeCancellation(t *testing.T) {
	for _, mode := range []string{"browser", "qr"} {
		t.Run(mode, func(t *testing.T) {
			handler, err := NewHandler(mode, time.Second, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err = handler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{Context: ctx})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled challenge returned %v", err)
			}
		})
	}
}

func TestAutomaticLogin(t *testing.T) {
	for _, tc := range []struct {
		desktop    bool
		path, want string
	}{
		{true, "chrome", "browser"},
		{true, "", "qr"},
		{false, "chrome", "qr"},
		{false, "", "qr"},
	} {
		got := automaticLogin(func() bool { return tc.desktop }, func() string { return tc.path })
		if got != tc.want {
			t.Errorf("desktop=%t browser=%q: got %q", tc.desktop, tc.path, got)
		}
	}
	for _, mode := range []string{"browser", "qr"} {
		h, err := NewHandler(mode, 0, nil)
		if err != nil || h.(*handler).mode != mode {
			t.Fatalf("explicit login %s: %v %v", mode, h, err)
		}
	}
}

func TestBrowserDiscovery(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux PATH candidates")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		bin, name  string
		compatible bool
	}{
		{"firefox", "Firefox", false},
		{"chromium", "Chromium", true},
		{"google-chrome", "Chrome", true},
		{"microsoft-edge-stable", "Edge", true},
	} {
		path := filepath.Join(dir, tc.bin)
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
		resolved, err := ResolveBrowserExecutable("")
		if tc.compatible {
			if err != nil || resolved != path {
				t.Fatal(resolved, err)
			}
		} else if !errors.Is(err, ErrBrowserUnsupported) {
			t.Fatal("unsupported browser did not report an error", err)
		}
		name, exe := DetectBrowser()
		if name != tc.name || tc.compatible && exe != path || !tc.compatible && exe != "" {
			t.Fatal(name, exe)
		}
	}
}
