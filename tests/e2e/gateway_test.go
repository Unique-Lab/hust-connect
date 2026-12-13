// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGatewayContract(t *testing.T) {
	g := &gateway{addr: "127.0.0.1:40100", node: "127.0.0.1:40101", sid: "valid"}
	const resource = `{"resourceType":{"appList":{}}}`
	for _, tc := range []struct {
		name, method, path, sid, body string
		status                        int
		want                          string
	}{
		{"version", "GET", "/public/manifest", "", "", 200, `"enable":false`},
		{"resume", "GET", "/passport/v1/public/authConfig?needTicket=1", "valid", "", 200, `"isLogin":1`},
		{"wrong session", "GET", "/passport/v1/public/authConfig?needTicket=1", "other", "", 401, ""},
		{"online", "GET", "/passport/v1/user/onlineInfo", "valid", "", 200, `"username":"student"`},
		{"missing session", "GET", "/passport/v1/user/onlineInfo", "", "", 401, ""},
		{"resource", "POST", "/controller/v1/user/clientResource", "valid", resource, 200, `"address":"127.0.0.1:40101"`},
		{"wrong method", "GET", "/controller/v1/user/clientResource", "valid", "", 400, ""},
		{"bad body", "POST", "/controller/v1/user/clientResource", "valid", "{}", 400, ""},
		{"unknown", "GET", "/other", "valid", "", 404, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://"+g.addr+tc.path, strings.NewReader(tc.body))
			r.Header.Set("x-sdp-rid", base64.StdEncoding.EncodeToString([]byte(g.addr)))
			r.Header.Set("x-csrf-token", "lab")
			if tc.sid != "" {
				r.AddCookie(&http.Cookie{Name: "sid", Value: tc.sid})
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status || tc.status == 200 && (!json.Valid(w.Body.Bytes()) || !strings.Contains(w.Body.String(), tc.want)) {
				t.Errorf("got HTTP %d, want %d and %q", w.Code, tc.status, tc.want)
			}
		})
	}
}

func TestGatewayOAuthContract(t *testing.T) {
	g := &gateway{addr: "127.0.0.1:40100", sid: "valid"}
	g.enableOAuth("grant", "old")
	const config = "/passport/v1/public/authConfig"
	for _, tc := range []struct {
		method, path, sid, body string
		status                  int
		want                    string
	}{
		{"GET", config + "?needTicket=1", "old", "", 200, `"isLogin":0`},
		{"GET", config + "?needTicket=1", "", "", 200, "https://127.0.0.1:40100/authorize"},
		{"GET", "/authorize", "", "", 302, oauthCallback + "?code=" + g.oauth.code},
		{"GET", oauthCallback + "?code=wrong", "", "", 401, ""},
		{"GET", oauthCallback + "?code=" + g.oauth.code, "", "", 302, "/portal/shortcut.html?data="},
		{"GET", oauthCallback + "?code=" + g.oauth.code, "", "", 401, ""},
		{"GET", config + "?mod=1", "", "", 200, `"csrfToken":"lab"`},
		{"POST", "/controller/v1/public/reportEnv", "", `{"ticket":"wrong"}`, 400, ""},
		{"POST", "/controller/v1/public/reportEnv", "", `{"ticket":"` + g.oauth.ticket + `","deviceId":"dev"}`, 200, `"code":0`},
		{"GET", "/passport/v1/auth/authCheck", "", "", 200, `"code":0`},
	} {
		r := httptest.NewRequest(tc.method, "https://"+g.addr+tc.path, strings.NewReader(tc.body))
		r.Header.Set("x-sdp-rid", base64.StdEncoding.EncodeToString([]byte(g.addr)))
		r.Header.Set("x-csrf-token", "lab")
		if tc.sid != "" {
			r.AddCookie(&http.Cookie{Name: "sid", Value: tc.sid})
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.Contains(w.Body.String()+w.Header().Get("Location"), tc.want) {
			t.Fatalf("%s got HTTP %d, want %d with expected payload", r.URL.Path, w.Code, tc.status)
		}
		if r.URL.Path == "/passport/v1/auth/authCheck" && !strings.Contains(w.Header().Get("Set-Cookie"), "sid=valid") {
			t.Fatal("missing session cookie")
		}
	}
}
