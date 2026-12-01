// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"syscall"

	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
)

func findOAuth2Browser() string {
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

func (h *handler) browserOAuth2(ctx context.Context, challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	path := findOAuth2Browser()
	if path == "" {
		return authchallenge.ExternalLoginResponse{}, errors.New("Chrome or Chromium was not found; install one or use --login=qr")
	}
	_, _ = fmt.Fprintln(h.output, "Complete school authorization in the temporary browser window. Close the window or press Ctrl+C to cancel.")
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

	profile, err := os.MkdirTemp("", "hust-connect-browser-*")
	if err != nil {
		return "", fmt.Errorf("create temporary browser profile: %w", err)
	}
	defer os.RemoveAll(profile)

	browserRead, send, err := os.Pipe()
	if err != nil {
		return "", fmt.Errorf("create DevTools pipe: %w", err)
	}
	defer send.Close()
	defer browserRead.Close()
	receive, browserWrite, err := os.Pipe()
	if err != nil {
		return "", fmt.Errorf("create DevTools pipe: %w", err)
	}
	defer receive.Close()
	defer browserWrite.Close()

	args := []string{
		"--user-data-dir=" + profile, "--remote-debugging-pipe", "--no-startup-window",
		"--no-first-run", "--no-default-browser-check", "--disable-background-networking",
		"--disable-breakpad", "--disable-crash-reporter",
	}
	cmd := exec.CommandContext(ctx, executable, append(args, extraArgs...)...)
	cmd.ExtraFiles = []*os.File{browserRead, browserWrite}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start browser: %w", err)
	}
	defer func() {
		_ = cmd.Cancel()
		_ = cmd.Wait()
	}()
	_ = browserRead.Close()
	_ = browserWrite.Close()
	stopIO := context.AfterFunc(ctx, func() {
		_ = receive.Close()
		_ = send.Close()
	})
	defer stopIO()

	cdp := devToolsPipe{send: send, receive: bufio.NewReader(receive)}
	return cdp.authorize(challenge, callback.EscapedPath())
}

type devToolsPipe struct {
	send    *os.File
	receive *bufio.Reader
	id      int
	session string
}

type devToolsMessage struct {
	ID        int             `json:"id"`
	Method    string          `json:"method"`
	SessionID string          `json:"sessionId"`
	Error     json.RawMessage `json:"error"`
	Result    json.RawMessage `json:"result"`
	Params    json.RawMessage `json:"params"`
}

type devToolsParams map[string]any

func (p *devToolsPipe) command(method string, params devToolsParams) (int, error) {
	p.id++
	command := devToolsParams{"id": p.id, "method": method, "params": params}
	if p.session != "" {
		command["sessionId"] = p.session
	}
	data, err := json.Marshal(command)
	if err == nil {
		_, err = p.send.Write(append(data, 0))
	}
	if err != nil {
		return 0, fmt.Errorf("could not send browser command %s", method)
	}
	return p.id, nil
}

func (p *devToolsPipe) read() (devToolsMessage, error) {
	data, err := p.receive.ReadBytes(0)
	if err != nil {
		return devToolsMessage{}, errors.New("browser closed before authorization finished (or could not start)")
	}
	var msg devToolsMessage
	if err := json.Unmarshal(data[:len(data)-1], &msg); err != nil {
		return devToolsMessage{}, errors.New("invalid DevTools pipe response")
	}
	return msg, nil
}

func (p *devToolsPipe) call(method string, params devToolsParams, result any) error {
	id, err := p.command(method, params)
	if err != nil {
		return err
	}
	for {
		msg, err := p.read()
		if err != nil {
			return err
		}
		if msg.ID != id {
			continue
		}
		if len(msg.Error) != 0 || (result != nil && json.Unmarshal(msg.Result, result) != nil) {
			return fmt.Errorf("browser command %s failed", method)
		}
		return nil
	}
}

func (p *devToolsPipe) authorize(challenge authchallenge.ExternalLoginChallenge, path string) (string, error) {
	var privateContext struct{ BrowserContextID string }
	if err := p.call("Target.createBrowserContext", devToolsParams{"disposeOnDetach": true}, &privateContext); err != nil {
		return "", err
	}
	var tab struct{ TargetID string }
	if err := p.call("Target.createTarget", devToolsParams{
		"url": "about:blank", "browserContextId": privateContext.BrowserContextID, "newWindow": true,
	}, &tab); err != nil {
		return "", err
	}
	var attached struct{ SessionID string }
	if err := p.call("Target.attachToTarget", devToolsParams{"targetId": tab.TargetID, "flatten": true}, &attached); err != nil {
		return "", err
	}
	p.session = attached.SessionID

	var page struct {
		FrameTree struct {
			Frame struct{ ID string }
		}
	}
	if err := p.call("Page.getFrameTree", nil, &page); err != nil {
		return "", err
	}
	if err := p.call("Fetch.enable", devToolsParams{"patterns": []devToolsParams{
		{"urlPattern": "https://*" + path + "*", "resourceType": "Document", "requestStage": "Request"},
	}}, nil); err != nil {
		return "", err
	}
	navigation, err := p.command("Page.navigate", devToolsParams{"url": challenge.LoginURL})
	if err != nil {
		return "", err
	}
	for {
		msg, err := p.read()
		if err != nil {
			return "", err
		}
		if msg.Method == "Target.detachedFromTarget" || msg.Method == "Inspector.detached" || msg.Method == "Inspector.targetCrashed" {
			return "", errors.New("the authorization window closed before login finished")
		}
		if len(msg.Error) != 0 {
			return "", errors.New("browser could not navigate or handle an authorization request")
		}
		if msg.ID == navigation {
			var result struct{ ErrorText string }
			if json.Unmarshal(msg.Result, &result) != nil || result.ErrorText != "" {
				return "", errors.New("the browser could not open the school login page")
			}
		}
		if msg.Method != "Fetch.requestPaused" || msg.SessionID != p.session {
			continue
		}
		var paused struct {
			RequestID string
			FrameID   string
			Request   struct{ URL, Method string }
		}
		if err := json.Unmarshal(msg.Params, &paused); err != nil {
			return "", errors.New("invalid browser authorization request")
		}
		params := devToolsParams{"requestId": paused.RequestID}
		if !authchallenge.MatchesOAuth2Callback(paused.Request.URL, challenge.CallbackURL) {
			if _, err := p.command("Fetch.continueRequest", params); err != nil {
				return "", err
			}
			continue
		}

		params["errorReason"] = "Aborted"
		if err := p.call("Fetch.failRequest", params, nil); err != nil {
			return "", err
		}
		if paused.FrameID != page.FrameTree.Frame.ID || paused.Request.Method != http.MethodGet {
			return "", errors.New("the school callback was not a top-level HTTPS GET navigation")
		}
		if err := authchallenge.ValidateOAuth2Callback(paused.Request.URL, challenge.CallbackURL); err != nil {
			return "", err
		}
		return paused.Request.URL, nil
	}
}
