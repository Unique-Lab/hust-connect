// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/inspector"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

var ErrBrowserStart = errors.New("start authorization browser")

func (h *handler) browserOAuth2(ctx context.Context, challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	path := h.browserExecutable
	if path != "" {
		var err error
		path, err = resolveBrowserExecutable(path)
		if err != nil {
			return authchallenge.ExternalLoginResponse{}, err
		}
	} else {
		path = findOAuth2Browser()
	}
	if path == "" {
		if h.output != nil {
			return authchallenge.ExternalLoginResponse{}, errors.New("Chrome or Chromium was not found; install one or use --login=qr")
		}
		return authchallenge.ExternalLoginResponse{}, fmt.Errorf("%w; set a browser path or choose QR login", ErrBrowserUnavailable)
	}
	if h.output != nil {
		_, _ = fmt.Fprintln(h.output, "Complete school authorization in the temporary browser window. Close the window or press Ctrl+C to cancel.")
	}
	callback, err := captureOAuth2Callback(ctx, path, challenge)
	return authchallenge.ExternalLoginResponse{CallbackURL: callback}, err
}

func captureOAuth2Callback(ctx context.Context, executable string, challenge authchallenge.ExternalLoginChallenge, extraOptions ...chromedp.ExecAllocatorOption) (string, error) {
	login, err := url.Parse(challenge.LoginURL)
	if err != nil || login.Scheme != "https" || login.Hostname() == "" || login.User != nil {
		return "", errors.New("the gateway did not supply a valid HTTPS login URL")
	}
	callback, err := url.Parse(challenge.CallbackURL)
	if err != nil || !authchallenge.MatchesOAuth2Callback(challenge.CallbackURL, challenge.CallbackURL) || callback.Path == "" {
		return "", errors.New("the gateway did not supply a valid HTTPS callback endpoint")
	}

	options := []chromedp.ExecAllocatorOption{
		chromedp.ExecPath(executable),
		chromedp.Flag("remote-debugging-pipe", true),
		chromedp.Flag("no-startup-window", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("no-default-browser-check", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-breakpad", true),
		chromedp.Flag("disable-crash-reporter", true),
		chromedp.Flag("no-sandbox", false),
	}
	allocator, stopAllocator := chromedp.NewExecAllocator(ctx, append(options, extraOptions...)...)
	defer stopAllocator()
	browserCtx, closeBrowser := chromedp.NewContext(allocator)
	defer closeBrowser()
	if _, err := chromedp.CallBrowser(browserCtx, browser.GetVersion, cdp.Empty{}); err != nil {
		return "", fmt.Errorf("%w: %w", ErrBrowserStart, err)
	}
	tab, closeTab := chromedp.NewContext(browserCtx, chromedp.WithNewBrowserContext())
	defer closeTab()
	return captureAuthorization(tab, challenge, callback.EscapedPath())
}

func captureAuthorization(tab context.Context, challenge authchallenge.ExternalLoginChallenge, path string) (string, error) {
	tree, err := chromedp.Call(tab, page.GetFrameTree, cdp.Empty{})
	if err != nil {
		return "", errors.New("could not open the authorization window")
	}
	mainFrame := tree.FrameTree.Frame.ID
	ctx, cancel := context.WithCancelCause(tab)
	defer cancel(nil)

	requests := make(chan *fetch.EventRequestPaused, 16)
	windowClosed := errors.New("the authorization window closed before login finished")
	if err := chromedp.Listen(ctx, func(event any) {
		switch event := event.(type) {
		case *fetch.EventRequestPaused:
			select {
			case requests <- event:
			default:
				cancel(errors.New("too many browser authorization requests"))
			}
		case *inspector.EventDetached, *inspector.EventTargetCrashed:
			cancel(windowClosed)
		}
	}); err != nil {
		return "", windowClosed
	}
	detached, err := chromedp.Detached(tab)
	if err != nil {
		return "", windowClosed
	}
	escapedPath := strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`).Replace(path)
	if _, err := chromedp.Call(ctx, fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{
		URLPattern:   "https://*" + escapedPath + "*",
		ResourceType: network.ResourceTypeDocument,
		RequestStage: fetch.RequestStageRequest,
	}}}); err != nil {
		return "", errors.New("could not enable browser authorization interception")
	}

	// Navigation can wait for an intercepted redirect before returning.
	navigation := make(chan error, 1)
	go func() {
		result, err := chromedp.Call(ctx, page.Navigate, page.NavigateParams{URL: challenge.LoginURL})
		if err == nil && result.ErrorText != "" {
			err = errors.New("the browser could not open the school login page")
		}
		navigation <- err
	}()
	for {
		select {
		case <-ctx.Done():
			return "", context.Cause(ctx)
		case <-detached:
			return "", windowClosed
		case err := <-navigation:
			if err != nil {
				if cause := context.Cause(ctx); cause != nil {
					return "", cause
				}
				return "", errors.New("the browser could not open the school login page")
			}
			navigation = nil
		case paused := <-requests:
			raw := paused.Request.URL
			if !authchallenge.MatchesOAuth2Callback(raw, challenge.CallbackURL) {
				if _, err := chromedp.Call(ctx, fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: paused.RequestID}); err != nil {
					return "", errors.New("could not continue a browser authorization request")
				}
				continue
			}
			// The aTrust session must be the first client to redeem the code.
			if _, err := chromedp.Call(ctx, fetch.FailRequest, fetch.FailRequestParams{
				RequestID: paused.RequestID, ErrorReason: network.ErrorReasonAborted,
			}); err != nil {
				return "", errors.New("could not stop the browser from sending the authorization callback")
			}
			if paused.FrameID != mainFrame || paused.Request.Method != http.MethodGet {
				return "", errors.New("the school callback was not a top-level HTTPS GET navigation")
			}
			if err := authchallenge.ValidateOAuth2Callback(raw, challenge.CallbackURL); err != nil {
				return "", err
			}
			return raw, nil
		}
	}
}
