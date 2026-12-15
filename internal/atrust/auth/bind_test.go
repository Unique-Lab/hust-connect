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
	"strings"
	"sync/atomic"
	"testing"
)

func TestBindAuthDeviceRejectsManualUnbind(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var payload struct {
			UnbindList string `json:"unbindList"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.UnbindList != "[]" {
			t.Errorf("unexpected bind payload: %+v, %v", payload, err)
		}
		fmt.Fprint(w, `{"code":0,"data":{"bindStatus":1,"trustedDeviceList":[{"id":"device-a"}]}}`)
	}))
	defer server.Close()

	if _, err := newTLSTestSession(server).requestStep(authStep{Service: "auth/bindAuthDevice"}); err == nil || !strings.Contains(err.Error(), "device limit") {
		t.Fatalf("device quota should be reported: %v", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("binding sent %d requests, want only the initial bind", got)
	}
}

func TestBindAuthDeviceWithoutQuota(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/passport/v1/auth/bindAuthDevice" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
		}
		fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/authCheck"}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)

	step, err := session.requestStep(authStep{Service: "auth/bindAuthDevice"})
	if err != nil {
		t.Fatal(err)
	}
	if step.Service != "auth/authCheck" {
		t.Fatalf("unexpected next step: %+v", step)
	}
}
