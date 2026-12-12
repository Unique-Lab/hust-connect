// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package hustauth provides the desktop HUST authorization handlers.
package hustauth

import (
	"context"
	"errors"
	"fmt"
	"image"
	"io"
	"os"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/qrdisplay"
	"github.com/boombuler/barcode"
)

const DefaultDomain = caslogin.DefaultDomain

func LoginMethod(domain string) auth.LoginMethod { return caslogin.LoginMethod(domain) }

type handler struct {
	authchallenge.UnsupportedHandler
	mode              string
	timeout           time.Duration
	output            io.Writer
	browserExecutable string
	presentQR         func(context.Context, barcode.Barcode) (func(), error)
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
	h.presentQR = func(ctx context.Context, code barcode.Barcode) (func(), error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return qrdisplay.PresentTerminal(output, code)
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
	if presentQR != nil {
		h.presentQR = func(ctx context.Context, code barcode.Barcode) (func(), error) {
			img, err := qrdisplay.Render(code)
			if err != nil {
				return nil, err
			}
			return presentQR(ctx, img)
		}
	}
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
