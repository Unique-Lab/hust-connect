// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/controller"
)

func TestLoginHandoffRedeemsOnlyOnce(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/callback" || r.URL.Query().Get("code") != "synthetic" {
			t.Error("received unexpected synthetic callback")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	client := NewClient(t.TempDir() + "/state")
	request, result := beginLogin(t, client, t.Context(), server.URL+"/callback")
	callback := server.URL + "/callback?code=synthetic"
	if client.SubmitOAuthCallback(request.AttemptID()-1, callback) ||
		client.SubmitOAuthCallback(request.AttemptID(), server.URL+"/wrong?code=synthetic") {
		t.Fatal("accepted a stale attempt or unexpected callback")
	}
	if requests.Load() != 0 || !client.SubmitOAuthCallback(request.AttemptID(), callback) ||
		client.SubmitOAuthCallback(request.AttemptID(), callback) {
		t.Fatal("callback was sent before handoff, rejected, or accepted twice")
	}
	outcome := <-result
	if outcome.err != nil || outcome.callback != callback {
		t.Fatal("valid callback did not reach the waiting Go handler")
	}
	resp, err := server.Client().Get(outcome.callback)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if requests.Load() != 1 {
		t.Fatal("synthetic callback was not redeemed exactly once")
	}
}

func TestLoginCancelAndMalformedResponse(t *testing.T) {
	const callback = "https://vpn.test/callback"
	client := NewClient(t.TempDir() + "/state")
	first, firstResult := beginLogin(t, client, t.Context(), callback)
	if !client.CancelLogin(first.AttemptID()) || !errors.Is((<-firstResult).err, errLoginCanceled) {
		t.Fatal("cancel did not end the waiting attempt")
	}

	second, secondResult := beginLogin(t, client, t.Context(), callback)
	if client.CancelLogin(first.AttemptID()) ||
		client.SubmitOAuthCallback(first.AttemptID(), callback+"?code=late") ||
		client.SubmitOAuthCallback(second.AttemptID(), callback+"?code=a&code=b") ||
		!errors.Is((<-secondResult).err, errLoginResponse) {
		t.Fatal("an old attempt affected the new attempt or a malformed callback was accepted")
	}

	expiring, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	third, thirdResult := beginLogin(t, client, expiring, callback)
	cancel(errLoginTimeout)
	if !errors.Is((<-thirdResult).err, errLoginTimeout) ||
		client.SubmitOAuthCallback(third.AttemptID(), callback+"?code=late") ||
		pendingLoginForTest(client) != nil {
		t.Fatal("expired context left a usable login attempt")
	}
}

func TestClearSessionRequiresDisconnect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "session.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	client := NewClient(path)
	defer client.Stop()
	roots := server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if err := client.session.Start(t.Context(), controller.Options{
		Gateway:   strings.TrimPrefix(server.URL, "https://"),
		StateFile: path,
		HTTPAddr:  "127.0.0.1:0",
		SOCKSAddr: "127.0.0.1:0",
		RootCAs:   roots,
	}); err != nil {
		t.Fatal(err)
	}
	if client.ClearSession() {
		t.Fatal("cleared the saved session during an active attempt")
	}
	if !client.Stop() {
		t.Fatal("could not stop the attempt")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("disconnect did not preserve session file: %v", err)
	}
	if !client.ClearSession() || !client.ClearSession() {
		t.Fatal("disconnected session could not be cleared idempotently")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("session file still present or unreadable after clear: %v", err)
	}
}

func TestSnapshotKeepsStateAndLoginWithinAttempt(t *testing.T) {
	client := NewClient(t.TempDir() + "/state")
	defer client.Stop()
	initial := client.Snapshot()
	if initial.AttemptID() != 0 || initial.Status() != "disconnected" || initial.ErrorCode() != "" || initial.PendingLogin() != nil {
		t.Fatalf("unexpected initial view: %+v", initial)
	}

	start := func(ctx context.Context, opts controller.Options) bool {
		client.lifecycle.Lock()
		defer client.lifecycle.Unlock()
		return client.startSession(ctx, opts)
	}
	if !start(t.Context(), controller.Options{StateFile: t.TempDir()}) { // reading a directory fails locally
		t.Fatal("first start not accepted")
	}
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	var failed *ClientSnapshot
	for {
		failed = client.Snapshot()
		if failed.AttemptID() == 1 && failed.Status() == "disconnected" {
			break
		}
		select {
		case <-deadline:
			t.Fatal("terminal view was not published")
		case <-tick.C:
		}
	}
	if failed.Stage() != "stopped" || failed.FailedAt() != "prepare" || failed.OnlineMillis() != 0 || failed.ErrorCode() != "connection" || failed.PendingLogin() != nil {
		t.Fatalf("unexpected failure view: %+v", failed)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	opts := controller.Options{
		Gateway: strings.TrimPrefix(server.URL, "https://"), StateFile: client.statePath,
		HTTPAddr: "127.0.0.1:0", SOCKSAddr: "127.0.0.1:0",
		RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
	}
	if !start(t.Context(), opts) || start(t.Context(), opts) {
		t.Fatal("first start must succeed and duplicate start must be rejected")
	}
	loginCtx, cancelLogin := context.WithCancel(t.Context())
	defer cancelLogin()
	request, result := beginLogin(t, client, loginCtx, "https://vpn.test/callback")
	connecting := client.Snapshot()
	if connecting.FailedAt() != "" || connecting.Reason() != "" || connecting.AttemptID() != 2 || connecting.Status() != "connecting" || connecting.ErrorCode() != "" || connecting.PendingLogin() != request {
		t.Fatalf("unexpected connecting view: %+v", connecting)
	}
	if !client.Stop() {
		t.Fatal("could not stop second attempt")
	}
	stopped := client.Snapshot()
	if stopped.Reason() != "stopped" || stopped.AttemptID() != 2 || stopped.Status() != "disconnected" || stopped.ErrorCode() != "" || stopped.PendingLogin() != nil {
		t.Fatalf("unexpected stopped view: %+v", stopped)
	}
	cancelLogin()
	<-result
	if connecting.Status() != "connecting" || connecting.PendingLogin() != request || failed.ErrorCode() != "connection" {
		t.Fatal("previous snapshots changed after publication")
	}
}

func pendingLoginForTest(client *Client) *LoginRequest {
	client.loginMu.Lock()
	defer client.loginMu.Unlock()
	return client.pendingLoginLocked()
}

func beginLogin(t *testing.T, client *Client, ctx context.Context, callback string) (*LoginRequest, <-chan loginResult) {
	t.Helper()
	request, result := beginQRLogin(t, client, ctx, callback)
	if !client.SelectLogin(request.AttemptID(), false) {
		t.Fatal("failed to open web login")
	}
	return pendingLoginForTest(client), result
}

func beginQRLogin(t *testing.T, client *Client, ctx context.Context, callback string) (*LoginRequest, <-chan loginResult) {
	t.Helper()
	result := make(chan loginResult, 1)
	go func() {
		response, err := client.handleLogin(authchallenge.ExternalLoginChallenge{
			Context:  ctx,
			LoginURL: "https://pass.hust.edu.cn/cas/login", CallbackURL: callback,
		})
		result <- loginResult{callback: response.CallbackURL, err: err}
	}()
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if request := pendingLoginForTest(client); request != nil {
			return request, result
		}
		select {
		case <-deadline:
			t.Fatal("no login attempt became pending")
		case <-tick.C:
		}
	}
}

func TestMobileLogFormat(t *testing.T) {
	if !strings.HasPrefix(FormatLog("problem", true), "WARN ") {
		t.Fatal("missing warning level")
	}
	line := FormatLog("one\ntwo", false)
	stamp, body, _ := strings.Cut(strings.TrimPrefix(line, "INFO "), " [android] ")
	if _, err := time.Parse("2006-01-02T15:04:05.000Z", stamp); err != nil || body != "one\\ntwo" {
		t.Fatal(line)
	}
}

func TestQRLoginRefreshAndWebFallback(t *testing.T) {
	client := NewClient(t.TempDir() + "/state")
	// The synthetic challenge has no authorization service, so QR must fail locally.
	const callback = "https://vpn.test/callback"
	first, result := beginQRLogin(t, client, t.Context(), callback)
	if first.QRState() == "" || client.SubmitOAuthCallback(first.AttemptID(), callback+"?code=mock") {
		t.Fatal("expected QR mode without web callback acceptance")
	}
	if !client.SelectLogin(first.AttemptID(), true) || client.CancelLogin(first.AttemptID()) {
		t.Fatal("stale cancellation or failed refresh")
	}
	var refreshed int64
	deadline := time.Now().Add(time.Second)
	for {
		next := pendingLoginForTest(client)
		if next == nil || next.AttemptID() == first.AttemptID() {
			t.Fatal("refresh did not replace the QR")
		}
		if next.QRState() == "failed" {
			refreshed = next.AttemptID()
			if !client.SelectLogin(next.AttemptID(), false) {
				t.Fatal("could not switch to web")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("QR failure did not reach UI")
		}
		time.Sleep(time.Millisecond)
	}
	web := pendingLoginForTest(client)
	if web.QRState() != "" || client.SelectLogin(refreshed, true) ||
		client.submitCallback(refreshed, callback+"?code=mock", true) {
		t.Fatal("stale QR affected web login")
	}
	if !client.CancelLogin(web.AttemptID()) || !errors.Is((<-result).err, errLoginCanceled) {
		t.Fatal("wrong login active after fallback")
	}
}

func TestForegroundCheckOnlyForCurrentReadyQR(t *testing.T) {
	client := NewClient(t.TempDir() + "/state")
	check := make(chan struct{}, 1)
	client.pending = &loginAttempt{ctx: t.Context(), request: &LoginRequest{id: 4, qrState: "ready"}, checkNow: check}
	client.CheckLogin(3)
	if len(check) != 0 {
		t.Fatal("stale page triggered a check")
	}
	client.CheckLogin(4)
	client.CheckLogin(4)
	if len(check) != 1 {
		t.Fatal("expected one pending check")
	}
	<-check
	for _, state := range []string{"loading", "failed", ""} {
		client.pending.request.qrState = state
		client.CheckLogin(4)
		if len(check) != 0 {
			t.Fatal("unexpected check for inactive QR")
		}
	}
}
