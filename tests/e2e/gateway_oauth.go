// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const oauthCallback = "/passport/v1/auth/httpsOauth2"

type authorization struct {
	mu                                 sync.Mutex
	mode, expired, code, ticket, stage string
}

func (g *gateway) enableOAuth(mode, expired string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.oauth = &authorization{mode: mode, expired: expired, code: rand.Text(), ticket: rand.Text()}
}

// Keep authorization codes single-use. Only the CLI exchanges the intercepted
// browser redirect and receives a session after reporting its device.
func (a *authorization) handle(g *gateway, w http.ResponseWriter, r *http.Request, cookie *http.Cookie, reply func(string, string), reject func(int)) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	base := "https://" + g.addr
	switch r.URL.Path {
	case "/passport/v1/public/authConfig":
		if r.Method != "GET" || r.Header.Get("x-sdp-rid") != base64.StdEncoding.EncodeToString([]byte(g.addr)) {
			reject(400)
			break
		}
		if cookie != nil {
			if cookie.Value != a.expired || a.expired == "" {
				reject(401)
				break
			}
			reply("expired", `{"code":0,"data":{"isLogin":0}}`)
			break
		}
		if r.URL.Query().Get("mod") == "1" && a.stage == "exchanged" {
			a.stage = "configured"
			reply("configured", `{"code":0,"data":{"csrfToken":"lab"}}`)
			break
		}
		if r.URL.Query().Get("needTicket") != "1" || a.stage != "" {
			reject(400)
			break
		}
		a.stage = "advertised"
		reply("discover", fmt.Sprintf(`{"code":0,"data":{"isLogin":0,"csrfToken":"lab","authServerInfoList":[{"loginDomain":"customOAuth39725","authType":"auth/httpsOauth2","loginUrl":"%s/authorize"}]}}`, base))
	case "/authorize":
		if r.Method != "GET" || a.stage != "advertised" {
			reject(400)
			break
		}
		a.stage = "authorized"
		g.record("authorize")
		query := "code=" + a.code
		switch a.mode {
		case "deny":
			query = "error=access_denied"
		case "invalid":
			query = "code=one&code=two"
		case "hold":
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
				reject(504)
			}
			return true
		}
		http.Redirect(w, r, base+oauthCallback+"?"+query, 302)
	case oauthCallback:
		if r.Method != "GET" || a.stage != "authorized" || a.mode != "grant" || r.URL.RawQuery != "code="+a.code || r.Header.Get("x-csrf-token") != "lab" {
			reject(401)
			break
		}
		a.stage = "exchanged"
		g.record("exchange")
		http.Redirect(w, r, base+"/portal/shortcut.html?data="+url.QueryEscape(`{"ticket":"`+a.ticket+`"}`), 302)
	case "/controller/v1/public/reportEnv":
		var payload struct{ Ticket, DeviceID string }
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if r.Method != "POST" || a.stage != "configured" || err != nil || json.Unmarshal(body, &payload) != nil || payload.Ticket != a.ticket || payload.DeviceID == "" {
			reject(400)
			break
		}
		a.stage = "reported"
		reply("report", `{"code":0}`)
	case "/passport/v1/auth/authCheck":
		if r.Method != "GET" || a.stage != "reported" {
			reject(400)
			break
		}
		a.stage = "complete"
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: g.sid, Secure: true, HttpOnly: true, Path: "/"})
		reply("authenticated", `{"code":0,"data":{}}`)
	default:
		return false
	}
	return true
}
