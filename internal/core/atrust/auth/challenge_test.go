// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
)

func TestSecondarySMSUsesStructuredChallengeResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/passport/v1/auth/sms" || r.URL.Query().Get("action") != "checkcode" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		var payload struct {
			Code              string `json:"code"`
			SkipSecondaryAuth string `json:"skipSecondaryAuth"`
			AuthID            string `json:"authId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if payload.Code != "654321" || payload.SkipSecondaryAuth != "1" || payload.AuthID != "sms-id" {
			t.Errorf("unexpected payload: %+v", payload)
		}
		fmt.Fprint(w, `{"code":0,"data":{}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	session.challengeHandler = authchallenge.HandlerFuncs{
		Code: func(challenge authchallenge.CodeChallenge) (authchallenge.CodeResponse, error) {
			if challenge.Kind != authchallenge.CodeSMS || !challenge.CanSkipSecondaryAuth {
				t.Fatalf("unexpected challenge: %+v", challenge)
			}
			return authchallenge.CodeResponse{Code: "654321", SkipSecondaryAuth: true}, nil
		},
	}
	step, err := session.smsCheckCode(authStep{Service: "auth/sms", AuthID: "sms-id", SMSMode: smsWithAuthID})
	if err != nil {
		t.Fatal(err)
	}
	if step.Service != "" {
		t.Fatalf("unexpected next step: %+v", step)
	}
}

func TestInteractiveOAuthUsesExternalLoginChallenge(t *testing.T) {
	session := NewSession("vpn.example.com", nil)
	session.challengeHandler = authchallenge.HandlerFuncs{
		ExternalLogin: func(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			if challenge.Kind != authchallenge.ExternalLoginOAuth2 || challenge.LoginURL != "https://idp.example/oauth" ||
				challenge.CallbackURL != "https://vpn.example.com"+httpsOauth2Path {
				t.Fatalf("unexpected challenge: %+v", challenge)
			}
			return authchallenge.ExternalLoginResponse{
				CallbackURL: "https://vpn.example.com/passport/v1/auth/httpsOauth2?code=oauth-code",
			}, nil
		},
	}
	callback, err := session.interactiveHttpsOauth2("https://idp.example/oauth")
	if err != nil {
		t.Fatal(err)
	}
	if callback != "https://vpn.example.com/passport/v1/auth/httpsOauth2?code=oauth-code" {
		t.Fatalf("callback = %q", callback)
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
