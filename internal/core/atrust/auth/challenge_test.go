// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
)

func TestInteractiveOAuthUsesExternalLoginChallenge(t *testing.T) {
	session := newDefaultTestSession("vpn.example.com")
	handler := authchallenge.HandlerFunc(func(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
		if challenge.LoginURL != "https://idp.example/oauth" ||
			challenge.CallbackURL != "https://vpn.example.com"+httpsOauth2Path {
			t.Fatalf("unexpected challenge: %+v", challenge)
		}
		return authchallenge.ExternalLoginResponse{
			CallbackURL: "https://vpn.example.com/passport/v1/auth/httpsOauth2?code=oauth-code",
		}, nil
	})
	callback, err := session.interactiveHttpsOauth2("https://idp.example/oauth", handler)
	if err != nil {
		t.Fatal(err)
	}
	if callback != "https://vpn.example.com/passport/v1/auth/httpsOauth2?code=oauth-code" {
		t.Fatalf("callback = %q", callback)
	}
}

func TestInteractiveOAuthRequiresHandler(t *testing.T) {
	const unsupported = "unsupported external login challenge: oauth2"
	for _, handler := range []authchallenge.Handler{
		nil,
		authchallenge.HandlerFunc(nil),
	} {
		session := newDefaultTestSession("vpn.example.com")
		callback, err := session.interactiveHttpsOauth2("https://idp.example/oauth", handler)
		if callback != "" || err == nil || err.Error() != unsupported {
			t.Fatalf("handler %#v: callback = %q, err = %v", handler, callback, err)
		}
	}
}

func TestOAuth2CallbackSubmittedOnceWithOriginalQuery(t *testing.T) {
	const query = "state=%2f%2B&code=mock%2bcode&extra=one&extra=two"
	var submissions atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		submissions.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != httpsOauth2Path ||
			r.URL.RawQuery != query || r.Header.Get("x-csrf-token") != "mock-csrf" {
			t.Errorf("unexpected callback request: %s %s", r.Method, r.URL)
		}
		ticket := url.QueryEscape(`{"ticket":"fake-ticket"}`)
		w.Header().Set("Location", "https://"+r.Host+"/portal/shortcut.html?data="+ticket)
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	session := newTLSTestSession(server)
	session.csrfToken = "mock-csrf"
	for _, invalid := range []string{
		strings.Replace(server.URL, "https:", "http:", 1) + httpsOauth2Path + "?" + query,
		server.URL + httpsOauth2Path + "/extra?" + query,
		"https://wrong.example" + httpsOauth2Path + "?" + query,
		server.URL + httpsOauth2Path + "?error=access_denied",
		server.URL + httpsOauth2Path + "?state=missing-code",
		server.URL + httpsOauth2Path + "?code=duplicate&code=duplicate",
	} {
		if err := session.httpsOauth2(invalid); err == nil {
			t.Fatal("invalid callback was accepted")
		}
	}
	if err := session.httpsOauth2(server.URL + httpsOauth2Path + "?" + query); err != nil {
		t.Fatal(err)
	}
	if got := submissions.Load(); got != 1 || session.ticket != "fake-ticket" {
		t.Fatalf("submissions = %d, ticket = %q", got, session.ticket)
	}
}
