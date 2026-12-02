// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
)

func TestSelectDomain(t *testing.T) {
	const cas = hustCASEndpoint + "/login"
	option := func(domain, login string) auth.AuthInfo {
		return auth.AuthInfo{AuthType: "auth/httpsOauth2", LoginDomain: domain, LoginURL: login}
	}
	preferred := option(DefaultDomain, cas)
	alternate := option("other", cas)
	foreign := option("foreign", "https://pass.hust.edu.cn.example.org/cas/login")
	password := auth.AuthInfo{AuthType: "auth/psw", LoginDomain: "password"}

	for _, tt := range []struct {
		name      string
		available []auth.AuthInfo
		explicit  string
		want      string
		wantError string
	}{
		{name: "default", available: []auth.AuthInfo{alternate, preferred}, want: DefaultDomain},
		{name: "explicit", available: []auth.AuthInfo{alternate, preferred}, explicit: "other", want: "other"},
		{name: "fallback", available: []auth.AuthInfo{foreign, alternate, password}, want: "other"},
		{name: "no fallback for explicit", available: []auth.AuthInfo{alternate, foreign, password}, explicit: "missing", wantError: `"foreign", "other"`},
		{name: "ambiguous fallback", available: []auth.AuthInfo{alternate, option("second", cas)}, wantError: `"other", "second"`},
		{name: "duplicate default", available: []auth.AuthInfo{preferred, preferred, alternate}, wantError: `"customOAuth39725", "other"`},
		{name: "no school candidate", available: []auth.AuthInfo{foreign, password}, wantError: `"foreign"`},
		{name: "no OAuth2 method", available: []auth.AuthInfo{password}, wantError: "no OAuth2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := selectDomain(tt.available, tt.explicit)
			if tt.wantError != "" {
				if got != "" || err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("selectDomain = %q, %v, want error containing %q", got, err, tt.wantError)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("selectDomain = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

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
