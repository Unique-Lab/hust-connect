// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

const (
	appID   = "portal"
	groupID = "major"
)

type gateway struct {
	addr, node, sid        string
	events                 *eventLog
	mu                     sync.Mutex
	extraApps, dns, backup string
	oauth                  *authorization
}

func newGateway(t *testing.T, cert tls.Certificate, nodeAddr, sid string, events *eventLog) *gateway {
	t.Helper()
	g := &gateway{node: nodeAddr, sid: sid, events: events}
	srv := httptest.NewUnstartedServer(g)
	g.addr = srv.Listener.Addr().String()
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.Config.ReadTimeout = 10 * time.Second
	srv.Config.WriteTimeout = 30 * time.Second
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // E04 deliberately fails the handshake.
	srv.StartTLS()
	t.Cleanup(func() {
		srv.Close()
		if events.count("gateway", "unexpected") != 0 {
			t.Error("unexpected gateway request")
		}
	})
	return g
}

func (g *gateway) seed(t *testing.T, path string) {
	t.Helper()
	data, err := json.Marshal(auth.ClientAuthData{Gateway: g.addr, DeviceID: "00112233445566778899aabbccddeeff", Cookies: []auth.Cookie{{Host: g.addr, Scheme: "https", Name: "sid", Value: g.sid}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func (g *gateway) setPolicy(extraApps, dns string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.extraApps, g.dns = extraApps, dns
}

func (g *gateway) resources() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	nodes := fmt.Sprintf(`{"type":"wan","address":%q}`, g.node)
	if g.backup != "" {
		nodes += fmt.Sprintf(`,{"type":"wan","address":%q}`, g.backup)
	}
	extra := ""
	if g.extraApps != "" {
		extra = "," + g.extraApps
	}
	return fmt.Sprintf(`{"code":0,"data":{
 "appList":{"data":{
 "config":{"nodeGroupConf":{"majorNodeGroup":{"id":%q},"nodeGroupList":[{"id":%q,"addressInfo":[%s]}]}},
 "appInfo":[{"apps":[{"id":%q,"nodeGroupId":%q,"accessModel":"L3VPN","enableTCPPrefL3":false,"addrPretend":false,
 "addressList":[{"protocol":"tcp","host":"portal.campus.test","port":"8080","ip":["192.0.2.10"]}]}%s]}]}},
 "sdpPolicy":{"data":{"clientOption":{"dnsOption":{"firstDNS":%q}}}}
 }}`, groupID, groupID, nodes, appID, groupID, extra, g.dns)
}

func (g *gateway) record(event string) {
	if g.events != nil {
		g.events.add("gateway", event, "", "ok")
	}
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reject := func(code int) {
		g.record("unexpected")
		http.Error(w, http.StatusText(code), code)
	}
	reply := func(event, body string) {
		g.record(event)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}
	if r.Host != g.addr || r.TLS == nil {
		reject(400)
		return
	}
	cookie, _ := r.Cookie("sid")
	valid := cookie != nil && cookie.Value == g.sid && g.sid != ""
	g.mu.Lock()
	a := g.oauth
	g.mu.Unlock()
	if a != nil && !valid && a.handle(g, w, r, cookie, reply, reject) {
		return
	}
	switch r.URL.Path {
	case "/public/manifest":
		if r.Method != "GET" || cookie != nil {
			reject(400)
			return
		}
		reply("manifest", `{"code":0,"data":{"options":{"tun0rtt":{"enable":false}}}}`)
	case "/passport/v1/public/authConfig":
		if r.Method != "GET" || r.Header.Get("x-sdp-rid") != base64.StdEncoding.EncodeToString([]byte(g.addr)) || r.URL.Query().Get("needTicket") != "1" {
			reject(400)
			return
		}
		if !valid {
			reject(401)
			return
		}
		reply("resume", `{"code":0,"data":{"isLogin":1,"csrfToken":"lab"}}`)
	case "/passport/v1/user/onlineInfo", "/controller/v1/user/clientResource":
		if !valid || r.Header.Get("x-csrf-token") != "lab" {
			reject(401)
			return
		}
		if r.URL.Path == "/passport/v1/user/onlineInfo" {
			if r.Method != "GET" {
				reject(400)
				return
			}
			reply("online", `{"code":0,"data":{"username":"student"}}`)
			return
		}
		var request struct{ ResourceType struct{ AppList *struct{} } }
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if r.Method != "POST" || err != nil || json.Unmarshal(body, &request) != nil || request.ResourceType.AppList == nil {
			reject(400)
			return
		}
		reply("resources", g.resources())
	default:
		reject(404)
	}
}
