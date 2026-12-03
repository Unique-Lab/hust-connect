// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEnhancedAuthStepEndpoint(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/passport/v1/auth/preEnhancedAuth" {
			t.Errorf("unexpected enhanced request: %s %s", r.Method, r.URL.Path)
		}
		if r.URL.Query().Get("authId") != "pre-id" {
			t.Errorf("missing enhanced authId: %s", r.URL.RawQuery)
		}
		fmt.Fprint(w, `{"code":0,"data":{"nextService":"auth/bindAuthDevice","nextServiceList":[{"authId":"bind-id","authType":"auth/bindAuthDevice"}]}}`)
	}))
	defer server.Close()

	session := newTLSTestSession(server)
	step, err := session.requestStep(authStep{Service: "auth/preEnhancedAuth", AuthID: "pre-id"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if step.Service != "auth/bindAuthDevice" || step.AuthID != "bind-id" {
		t.Fatalf("unexpected next step: %+v", step)
	}
}
