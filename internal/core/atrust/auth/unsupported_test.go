// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"strings"
	"testing"
)

func TestContinueAuthRejectsUnsupportedGatewayChallenges(t *testing.T) {
	for _, service := range []string{"auth/sms", "auth/sendSms", "auth/customSms", "auth/totp", "auth/radius", "auth/challenge", "auth/token"} {
		t.Run(service, func(t *testing.T) {
			err := (&Session{}).continueAuth(authStep{Service: service})
			if err == nil || !strings.Contains(err.Error(), service) {
				t.Fatalf("unexpected outcome for %s: %v", service, err)
			}
		})
	}
	if step := authStepFromData(authStepData{NextServiceList: []authServiceInfo{{AuthID: "opaque"}}}); step.Service == "" {
		t.Fatal("untyped gateway challenge was treated as completed authentication")
	}
}
