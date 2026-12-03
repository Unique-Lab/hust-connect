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

	"github.com/HIkaede/hust-connect/internal/controller"
	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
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
		client.PendingLogin() != nil {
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

func beginLogin(t *testing.T, client *Client, ctx context.Context, callback string) (*LoginRequest, <-chan loginResult) {
	t.Helper()
	result := make(chan loginResult, 1)
	go func() {
		response, err := client.handleLogin(authchallenge.ExternalLoginChallenge{
			Context: ctx, Kind: authchallenge.ExternalLoginOAuth2,
			LoginURL: "https://pass.hust.edu.cn/cas/login", CallbackURL: callback,
		})
		result <- loginResult{callback: response.CallbackURL, err: err}
	}()
	deadline := time.After(time.Second)
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		if request := client.PendingLogin(); request != nil {
			return request, result
		}
		select {
		case <-deadline:
			t.Fatal("no login attempt became pending")
		case <-tick.C:
		}
	}
}
