// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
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

func captureOAuth2Callback(ctx context.Context, executable string, challenge authchallenge.ExternalLoginChallenge, extraArgs ...string) (string, error) {
	login, err := url.Parse(challenge.LoginURL)
	if err != nil || login.Scheme != "https" || login.Hostname() == "" || login.User != nil {
		return "", errors.New("the gateway did not supply a valid HTTPS login URL")
	}
	callback, err := url.Parse(challenge.CallbackURL)
	if err != nil || !authchallenge.MatchesOAuth2Callback(challenge.CallbackURL, challenge.CallbackURL) || callback.Path == "" {
		return "", errors.New("the gateway did not supply a valid HTTPS callback endpoint")
	}

	browser, err := startBrowser(ctx, executable, extraArgs)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBrowserStart, err)
	}
	defer browser.Close()

	startCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	var version struct {
		Product string `json:"product"`
	}
	err = browser.client.call(startCtx, "", "Browser.getVersion", nil, &version)
	cancel()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBrowserStart, err)
	}
	sessionID, targetID, err := openAuthorizationTab(ctx, browser.client)
	if err != nil {
		return "", errors.New("could not open the authorization window")
	}
	return captureAuthorization(ctx, browser.client, sessionID, targetID, challenge, callback.EscapedPath())
}

func openAuthorizationTab(ctx context.Context, client *cdpClient) (sessionID, targetID string, err error) {
	var browserContext struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := client.call(ctx, "", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true}, &browserContext); err != nil {
		return "", "", err
	}
	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := client.call(ctx, "", "Target.createTarget", map[string]any{
		"url":              "about:blank",
		"browserContextId": browserContext.BrowserContextID,
		"newWindow":        true,
	}, &created); err != nil {
		return "", "", err
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := client.call(ctx, "", "Target.attachToTarget", map[string]any{
		"targetId": created.TargetID,
		"flatten":  true,
	}, &attached); err != nil {
		return "", "", err
	}
	return attached.SessionID, created.TargetID, nil
}

func captureAuthorization(ctx context.Context, client *cdpClient, sessionID, targetID string, challenge authchallenge.ExternalLoginChallenge, path string) (string, error) {
	var tree struct {
		FrameTree struct {
			Frame struct {
				ID string `json:"id"`
			} `json:"frame"`
		} `json:"frameTree"`
	}
	if err := client.call(ctx, sessionID, "Page.getFrameTree", nil, &tree); err != nil {
		return "", errors.New("could not open the authorization window")
	}
	mainFrame := tree.FrameTree.Frame.ID
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	windowClosed := errors.New("the authorization window closed before login finished")
	escapedPath := strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`).Replace(path)
	if err := client.call(ctx, sessionID, "Fetch.enable", map[string]any{
		"patterns": []map[string]any{{
			"urlPattern":   "https://*" + escapedPath + "*",
			"resourceType": "Document",
			"requestStage": "Request",
		}},
	}, nil); err != nil {
		return "", errors.New("could not enable browser authorization interception")
	}

	// Navigation can wait for an intercepted redirect before returning.
	navigation := make(chan error, 1)
	go func() {
		var result struct {
			ErrorText string `json:"errorText"`
		}
		err := client.call(ctx, sessionID, "Page.navigate", map[string]any{"url": challenge.LoginURL}, &result)
		if err == nil && result.ErrorText != "" {
			err = errors.New("the browser could not open the school login page")
		}
		navigation <- err
	}()
	for {
		select {
		case <-ctx.Done():
			return "", context.Cause(ctx)
		case <-client.Done():
			if ctx.Err() != nil {
				return "", context.Cause(ctx)
			}
			if errors.Is(client.Err(), errTooManyBrowserRequests) {
				return "", errTooManyBrowserRequests
			}
			return "", windowClosed
		case err := <-navigation:
			if err != nil {
				if cause := context.Cause(ctx); cause != nil {
					return "", cause
				}
				return "", errors.New("the browser could not open the school login page")
			}
			navigation = nil
		case event := <-client.Events():
			switch event.Method {
			case "Fetch.requestPaused":
				if event.SessionID != sessionID {
					continue
				}
				var paused struct {
					RequestID string `json:"requestId"`
					Request   struct {
						URL    string `json:"url"`
						Method string `json:"method"`
					} `json:"request"`
					FrameID string `json:"frameId"`
				}
				if err := json.Unmarshal(event.Params, &paused); err != nil {
					return "", errors.New("invalid browser authorization event")
				}
				raw := paused.Request.URL
				if !authchallenge.MatchesOAuth2Callback(raw, challenge.CallbackURL) {
					if err := client.call(ctx, sessionID, "Fetch.continueRequest", map[string]any{
						"requestId": paused.RequestID,
					}, nil); err != nil {
						return "", errors.New("could not continue a browser authorization request")
					}
					continue
				}
				// The aTrust session must be the first client to redeem the code.
				if err := client.call(ctx, sessionID, "Fetch.failRequest", map[string]any{
					"requestId":   paused.RequestID,
					"errorReason": "Aborted",
				}, nil); err != nil {
					return "", errors.New("could not stop the browser from sending the authorization callback")
				}
				if paused.FrameID != mainFrame || paused.Request.Method != http.MethodGet {
					return "", errors.New("the school callback was not a top-level HTTPS GET navigation")
				}
				if err := authchallenge.ValidateOAuth2Callback(raw, challenge.CallbackURL); err != nil {
					return "", err
				}
				return raw, nil
			case "Inspector.detached", "Inspector.targetCrashed":
				if event.SessionID == sessionID {
					return "", windowClosed
				}
			case "Target.detachedFromTarget":
				var params struct {
					SessionID string `json:"sessionId"`
					TargetID  string `json:"targetId"`
				}
				if json.Unmarshal(event.Params, &params) == nil &&
					(params.SessionID == sessionID || params.TargetID == targetID) {
					return "", windowClosed
				}
			case "Target.targetDestroyed", "Target.targetCrashed":
				var params struct {
					TargetID string `json:"targetId"`
				}
				if json.Unmarshal(event.Params, &params) == nil && params.TargetID == targetID {
					return "", windowClosed
				}
			}
		}
	}
}
