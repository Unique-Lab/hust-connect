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
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/qrdisplay"
	"github.com/boombuler/barcode"
)

type handler struct {
	checkNow          <-chan struct{}
	mode              string
	timeout           time.Duration
	output            io.Writer
	browserExecutable string
	showQR            func(context.Context, image.Image) (func(), error)
}

func automaticLogin(desktop func() bool, browser func() string) string {
	if desktop() && browser() != "" {
		return "browser"
	}
	return "qr"
}

// UsesSystemProxy reports the resolved desktop login path, including auto mode.
func (h *handler) UsesSystemProxy() bool { return h.mode != "qr" }

// NewHandler uses a mode-specific timeout when timeout is zero.
func NewHandler(mode string, timeout time.Duration, output io.Writer) (authchallenge.Handler, error) {
	if mode == "auto" {
		mode = automaticLogin(desktopAvailable, findOAuth2Browser)
	}
	if output == nil {
		output = io.Discard
	}
	return newHandler(&handler{mode: mode, timeout: timeout, output: output})
}

// NewDesktopHandler creates an explicit browser or QR login handler. A QR
// presenter runs on the authentication goroutine and can return a function
// to dismiss its image when that challenge ends.
func NewDesktopHandler(mode string, timeout time.Duration, browserExecutable string, presentQR func(context.Context, image.Image) (func(), error)) (authchallenge.Handler, error) {
	return newHandler(&handler{mode: mode, timeout: timeout, browserExecutable: browserExecutable, showQR: presentQR})
}

// NewQRHandler allows the foreground app to request an early status check.
func NewQRHandler(checkNow <-chan struct{}, presentQR func(context.Context, image.Image) (func(), error)) (authchallenge.Handler, error) {
	return newHandler(&handler{mode: "qr", checkNow: checkNow, showQR: presentQR})
}

func newHandler(h *handler) (authchallenge.Handler, error) {
	if h.mode != "browser" && h.mode != "qr" {
		choices := "browser or qr"
		if h.output != nil {
			choices = "auto, browser, or qr"
		}
		return nil, fmt.Errorf("invalid login mode %q; choose %s", h.mode, choices)
	}
	if h.timeout < 0 {
		return nil, errors.New("login timeout must be non-negative")
	}
	if h.mode == "qr" && h.output == nil && h.showQR == nil {
		return nil, errors.New("QR login requires an image presenter")
	}
	if h.timeout == 0 {
		h.timeout = 10 * time.Minute
		if h.mode == "qr" {
			h.timeout = 3 * time.Minute
		}
	}
	return h, nil
}

func (h *handler) presentQR(ctx context.Context, code barcode.Barcode) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.output != nil {
		return qrdisplay.PresentTerminal(h.output, code)
	}
	img, err := qrdisplay.Render(code)
	if err != nil {
		return nil, err
	}
	return h.showQR(ctx, img)
}

func (h *handler) HandleExternalLogin(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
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
