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
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
)

func selectMockLogin(available []AuthInfo) (AuthInfo, error) {
	if len(available) != 1 || available[0].LoginDomain != "mock" || available[0].AuthType != "auth/httpsOauth2" {
		return AuthInfo{}, errors.New("expected one mock OAuth2 method")
	}
	return available[0], nil
}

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
	session := newTLSTestSession(server)
	result, err := session.Login(selectMockLogin, LoginOptions{
		ChallengeHandler: authchallenge.HandlerFunc(func(authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			t.Fatal("valid session prompted for browser login")
			return authchallenge.ExternalLoginResponse{}, nil
		}),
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

func TestAuthConfigReadsOAuthMethodWithExtraFields(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"authServerInfoList":[{"loginDomain":"cas","authId":"1","authType":"auth/httpsOauth2","subType":"default","authName":"CAS","loginUrl":"https://idp.example/login"}]}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	_, list, err := session.authConfig(session.ctx, authDiscovery)
	if err != nil {
		t.Fatalf("authConfig() error = %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("auth info entries = %d, want 1", len(list))
	}
	if want := (AuthInfo{LoginDomain: "cas", AuthType: "auth/httpsOauth2", LoginURL: "https://idp.example/login"}); list[0] != want {
		t.Fatalf("auth info = %+v, want %+v", list[0], want)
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
	_, err := session.Login(selectMockLogin, LoginOptions{
		Cookies: []Cookie{{Host: session.baseHost, Scheme: "https", Name: "sid", Value: "expired-mock-sid"}},
		ChallengeHandler: authchallenge.HandlerFunc(func(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			if challenge.LoginURL != login || challenge.CallbackURL != server.URL+httpsOauth2Path {
				t.Fatalf("unexpected OAuth2 challenge: %+v", challenge)
			}
			return authchallenge.ExternalLoginResponse{}, canceled
		}),
	})
	if !errors.Is(err, canceled) {
		t.Fatalf("expired session did not reach the fresh login challenge: %v", err)
	}
	if got := rejected.Load(); got != 1 {
		t.Fatalf("expired cookie was submitted %d times, want 1", got)
	}
}

func TestRestoreClassifiesOnlineInfoBeforePrompt(t *testing.T) {
	for _, tt := range []struct {
		name       string
		status     int
		response   string
		wantPrompt bool
	}{
		{"expired SID", 200, `{"code":75500002}`, true},
		{"HTTP unauthorized", 401, "", true},
		{"temporary HTTP failure", 503, `{"code":75500002}`, false},
		{"temporary business failure", 200, `{"code":123}`, false},
		{"malformed success", 200, `{}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var configs, prompts int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					configs++
					if configs == 1 {
						fmt.Fprint(w, `{"code":0,"data":{"isLogin":1}}`)
					} else {
						if _, err := r.Cookie("sid"); err == nil {
							t.Error("fresh authConfig sent the expired SID")
						}
						fmt.Fprint(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"loginDomain":"mock","authType":"auth/httpsOauth2","loginUrl":"https://idp.example/login"}]}}`)
					}
				case "/passport/v1/user/onlineInfo":
					w.WriteHeader(tt.status)
					fmt.Fprint(w, tt.response)
				default:
					t.Errorf("unexpected request %v", r.URL.Path)
				}
			}))
			defer server.Close()
			s := newTLSTestSession(server)
			promptErr := errors.New("end of mock login")
			_, err := s.Login(selectMockLogin, LoginOptions{
				Cookies: []Cookie{{Scheme: "https", Host: s.baseHost, Name: "sid", Value: "saved"}},
				ChallengeHandler: authchallenge.HandlerFunc(func(authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
					prompts++
					return authchallenge.ExternalLoginResponse{}, promptErr
				}),
			})
			if err == nil || errors.Is(err, promptErr) != tt.wantPrompt {
				t.Fatalf("login error = %v, expected prompt %t", err, tt.wantPrompt)
			}
			if tt.wantPrompt && (prompts != 1 || configs != 2) || !tt.wantPrompt && (prompts != 0 || configs != 1) {
				t.Fatalf("configs=%d prompts=%d", configs, prompts)
			}
		})
	}
}

func TestLoginRequiresHandlerOnlyWhenInteractionNeeded(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/passport/v1/public/authConfig" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"loginDomain":"mock","authType":"auth/httpsOauth2","loginUrl":"https://idp.example/login"}]}}`)
	}))
	defer server.Close()
	session := newTLSTestSession(server)
	_, err := session.Login(selectMockLogin, LoginOptions{})
	if err == nil || err.Error() != "unsupported external login challenge: oauth2" {
		t.Fatalf("Login() error = %v", err)
	}
}

func TestResourceResponseErrors(t *testing.T) {
	for _, tt := range []struct {
		name               string
		status             int
		body               string
		truncated, invalid bool
	}{
		{"business rejection", 200, `{"code":10000004}`, false, true},
		{"HTTP rejection", 403, `{}`, false, true},
		{"service failure", 503, `{"code":75500002}`, false, false},
		{"business failure", 200, `{"code":123,"data":{}}`, false, false},
		{"no envelope", 200, `{}`, false, false},
		{"missing data", 200, `{"code":0}`, false, false},
		{"truncated body", 200, `{"code":0,"data":{}}`, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tt.truncated {
					w.Header().Set("Content-Length", "1024")
				}
				w.WriteHeader(tt.status)
				fmt.Fprint(w, tt.body)
			}))
			defer server.Close()
			body, err := newTLSTestSession(server).ClientResource()
			if err == nil || body != nil || errors.Is(err, ErrSessionInvalid) != tt.invalid {
				t.Fatalf("ClientResource = %s, %v", body, err)
			}
		})
	}
}

func TestInteractiveLoginRequiresFinalSession(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":0,"authServerInfoList":[{"loginDomain":"mock","authType":"auth/httpsOauth2","loginUrl":"https://idp.example/login"}]}}`)
		case httpsOauth2Path:
			ticket := url.QueryEscape(`{"ticket":"fake-ticket"}`)
			w.Header().Set("Location", "https://"+r.Host+"/portal/shortcut.html?data="+ticket)
			w.WriteHeader(http.StatusFound)
		case "/controller/v1/public/reportEnv", "/passport/v1/auth/authCheck":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "temporary", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{}}`)
		case "/passport/v1/user/onlineInfo":
			http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1})
			fmt.Fprint(w, `{"code":0,"data":{"username":"student"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	session := newTLSTestSession(server)
	result, err := session.Login(selectMockLogin, LoginOptions{
		ChallengeHandler: authchallenge.HandlerFunc(func(c authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
			return authchallenge.ExternalLoginResponse{CallbackURL: c.CallbackURL + "?code=mock&state=mock"}, nil
		}),
	})
	if !errors.Is(err, ErrSessionInvalid) || result.Username != "" || len(result.Cookies) != 0 {
		t.Fatalf("missing final session did not invalidate login, error = %v", err)
	}
}
