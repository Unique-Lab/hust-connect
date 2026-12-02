// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package hustauth handles HUST's external OAuth2 authorization.
package hustauth

import (
	"context"
	"errors"
	"fmt"
	"image"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
)

const DefaultDomain = "customOAuth39725"

func LoginMethod(domain string) auth.LoginMethod {
	return auth.HTTPSOauth2Login{
		SelectDomain: func(available []auth.AuthInfo) (string, error) {
			return selectDomain(available, domain)
		},
	}
}

func selectDomain(available []auth.AuthInfo, explicit string) (string, error) {
	wanted := explicit
	if wanted == "" {
		wanted = DefaultDomain
	}
	var candidates, fallback []string
	exact := 0
	for _, candidate := range available {
		if candidate.AuthType != "auth/httpsOauth2" || candidate.LoginDomain == "" {
			continue
		}
		candidates = append(candidates, candidate.LoginDomain)
		if candidate.LoginDomain == wanted {
			exact++
		}
		login, err := url.Parse(candidate.LoginURL)
		if err == nil && isHUSTCAS(login) && login.EscapedPath() == "/cas/login" {
			fallback = append(fallback, candidate.LoginDomain)
		}
	}
	if exact == 1 {
		return wanted, nil
	}
	if explicit == "" && exact == 0 && len(fallback) == 1 {
		// A duplicate domain would make an explicit override ambiguous too.
		matches := 0
		for _, domain := range candidates {
			if domain == fallback[0] {
				matches++
			}
		}
		if matches == 1 {
			return fallback[0], nil
		}
	}
	if len(candidates) == 0 {
		return "", errors.New("gateway advertised no OAuth2 authentication domains")
	}
	slices.Sort(candidates)
	domains := make([]string, 0, len(candidates))
	for _, candidate := range slices.Compact(candidates) {
		domains = append(domains, fmt.Sprintf("%q", candidate))
	}
	return "", fmt.Errorf("OAuth2 domain %q did not select one HUST login; choose --auth-domain from %s", wanted, strings.Join(domains, ", "))
}

type handler struct {
	authchallenge.UnsupportedHandler
	mode              string
	timeout           time.Duration
	output            io.Writer
	browserExecutable string
	presentQR         func(context.Context, image.Image) (func(), error)
}

// NewHandler uses a mode-specific timeout when timeout is zero.
func NewHandler(mode string, timeout time.Duration, output io.Writer) (authchallenge.Handler, error) {
	if mode == "auto" {
		mode = "qr"
		if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
			mode = "browser"
		}
	}
	if mode != "browser" && mode != "qr" {
		return nil, fmt.Errorf("invalid login mode %q; choose auto, browser, or qr", mode)
	}
	h, err := newHandler(mode, timeout)
	if err != nil {
		return nil, err
	}
	if output == nil {
		output = io.Discard
	}
	h.output = output
	h.presentQR = func(_ context.Context, img image.Image) (func(), error) {
		return presentCLIQR(output, img)
	}
	return h, nil
}

// NewDesktopHandler creates an explicit browser or QR login handler. A QR
// presenter runs on the authentication goroutine and can return a function
// to dismiss its image when that challenge ends.
func NewDesktopHandler(mode string, timeout time.Duration, browserExecutable string, presentQR func(context.Context, image.Image) (func(), error)) (authchallenge.Handler, error) {
	if mode != "browser" && mode != "qr" {
		return nil, fmt.Errorf("invalid login mode %q; choose browser or qr", mode)
	}
	h, err := newHandler(mode, timeout)
	if err != nil {
		return nil, err
	}
	if mode == "qr" && presentQR == nil {
		return nil, errors.New("QR login requires an image presenter")
	}
	h.browserExecutable = browserExecutable
	h.presentQR = presentQR
	return h, nil
}

func newHandler(mode string, timeout time.Duration) (*handler, error) {
	if timeout < 0 {
		return nil, errors.New("login timeout must be non-negative")
	}
	if timeout == 0 {
		timeout = 10 * time.Minute
		if mode == "qr" {
			timeout = 3 * time.Minute
		}
	}
	return &handler{mode: mode, timeout: timeout}, nil
}

func (h *handler) HandleExternalLogin(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	if challenge.Kind != authchallenge.ExternalLoginOAuth2 {
		return h.UnsupportedHandler.HandleExternalLogin(challenge)
	}
	ctx := challenge.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, h.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return authchallenge.ExternalLoginResponse{}, err
	}

	authorize := h.browserOAuth2
	if h.mode == "qr" {
		authorize = h.qrOAuth2
	}
	response, err := authorize(ctx, challenge)
	if ctx.Err() != nil {
		return authchallenge.ExternalLoginResponse{}, fmt.Errorf("waiting for %s authorization: %w", h.mode, ctx.Err())
	}
	return response, err
}
