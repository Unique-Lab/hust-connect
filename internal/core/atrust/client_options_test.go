// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"net"
	"strings"
	"testing"
)

func TestNewClientMapsOptions(t *testing.T) {
	dialer := &net.Dialer{}
	var keyLogWriter strings.Builder

	c := NewClient(ClientOptions{
		Session: SessionOptions{
			Username: "user",
			SID:      "sid",
			DeviceID: "device-id",
			SignKey:  "sign-key",
		},
		UnderlayDialer:  dialer,
		TLSKeyLogWriter: &keyLogWriter,
	})
	t.Cleanup(c.Close)

	ticket, err := c.sessionSID()
	if err != nil || c.Username != "user" || ticket.sid != "sid" || c.DeviceID != "device-id" || c.SignKey != "sign-key" {
		t.Fatalf("session options were not mapped: %+v", c)
	}
	if c.underlayDialer != dialer || c.tlsKeyLogWriter != &keyLogWriter {
		t.Fatal("transport dependencies were not mapped")
	}
}
