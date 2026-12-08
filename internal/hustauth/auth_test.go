// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
)

func TestDesktopBrowserRejectsInvalidExecutable(t *testing.T) {
	for _, path := range []string{"chrome", filepath.Join(t.TempDir(), "missing-chrome")} {
		h, err := NewDesktopHandler("browser", time.Second, path, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = h.HandleExternalLogin(authchallenge.ExternalLoginChallenge{Kind: authchallenge.ExternalLoginOAuth2})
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
			_, err = handler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{Context: ctx, Kind: authchallenge.ExternalLoginOAuth2})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled challenge returned %v", err)
			}
		})
	}
}
