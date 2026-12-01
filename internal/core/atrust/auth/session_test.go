// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
)

func TestLoginReturnsRefreshedCookiesForExistingSession(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			cookie, err := r.Cookie("sid")
			if err != nil || cookie.Value != "stored-session-cookie" {
				t.Errorf("authConfig sid cookie = %#v, %v", cookie, err)
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "refreshed-session-cookie", Path: "/"})
			fmt.Fprint(w, "{\"data\":{\"isLogin\":1,\"csrfToken\":\"csrf\"}}")
		case "/passport/v1/user/onlineInfo":
			fmt.Fprint(w, "{\"code\":0,\"data\":{\"username\":\"student\"}}")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "https://")
	session := NewSession(host, nil)
	result, err := session.Login(HTTPSOauth2Login{Domain: "mock"}, LoginOptions{
		ChallengeHandler: authchallenge.HandlerFuncs{
			ExternalLogin: func(authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
				t.Fatal("valid session prompted for browser login")
				return authchallenge.ExternalLoginResponse{}, nil
			},
		},
		DeviceID: "0123456789abcdef0123456789abcdef",
		Cookies: []Cookie{{
			Host:   host,
			Scheme: "https",
			Name:   "sid",
			Value:  "stored-session-cookie",
		}},
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if result.Username != "student" {
		t.Fatalf("Username = %q, want student", result.Username)
	}
	if result.SID != "refreshed-session-cookie" {
		t.Fatalf("SID = %q, want refreshed-session-cookie", result.SID)
	}

	var sid string
	for _, cookie := range result.Cookies {
		if cookie.Name == "sid" {
			sid = cookie.Value
			break
		}
	}
	if sid != "refreshed-session-cookie" {
		t.Fatalf("returned sid cookie = %q, want refreshed-session-cookie", sid)
	}
}

func TestAuthInfoPreservesAuthIDAndSubType(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"authServerInfoList":[{"loginDomain":"local","authId":"1","authType":"auth/psw","subType":"default","authName":"Local Password Auth","loginUrl":""}]}}`)
	}))
	defer server.Close()

	host := strings.TrimPrefix(server.URL, "https://")
	list, err := NewSession(host, nil).GetAuthInfoList()
	if err != nil {
		t.Fatalf("GetAuthInfoList() error = %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("auth info entries = %d, want 1", len(list))
	}
	if list[0].AuthID != "1" || list[0].SubType != "default" {
		t.Fatalf("auth info = %+v, want authId=1 subType=default", list[0])
	}
}

func TestLoginRetriesExpiredSavedSessionWithoutCookies(t *testing.T) {
	const login = "https://idp.example/login"
	var rejected atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if _, err := r.Cookie("sid"); err == nil {
			rejected.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"loginDomain":"mock","authType":"auth/httpsOauth2","loginUrl":%q}]}}`, login)
	}))
	defer server.Close()
	session := newTLSTestSession(server)
	canceled := errors.New("mock user canceled")
	_, err := session.Login(HTTPSOauth2Login{Domain: "mock"}, LoginOptions{
		Cookies: []Cookie{{Host: session.baseHost, Scheme: "https", Name: "sid", Value: "expired-mock-sid"}},
		ChallengeHandler: authchallenge.HandlerFuncs{
			ExternalLogin: func(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
				if challenge.LoginURL != login || challenge.CallbackURL != server.URL+httpsOauth2Path {
					t.Fatalf("unexpected OAuth2 challenge: %+v", challenge)
				}
				return authchallenge.ExternalLoginResponse{}, canceled
			},
		},
	})
	if !errors.Is(err, canceled) {
		t.Fatalf("expired session did not reach the fresh login challenge: %v", err)
	}
	if got := rejected.Load(); got != 1 {
		t.Fatalf("expired cookie was submitted %d times, want 1", got)
	}
}
