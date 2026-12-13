// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNodeHandshake(t *testing.T) {
	const auth = `{"sid":"s","appId":"portal","destAddr":"portal.campus.test:8080","url":"tcp://portal.campus.test:8080","destIP":"192.0.2.10"}`
	const ipAuth = `{"sid":"s","appId":"portal","destAddr":"192.0.2.10:8080","url":"tcp://192.0.2.10:8080"}`
	request := func(prefix, payload, dest string) string {
		return prefix + string(binary.BigEndian.AppendUint16(nil, uint16(len(payload)))) + payload + dest
	}
	const tcp = "\x05\x01\x81\x53\x03"
	const dst = "\x05\x01\x00\x01\xc0\x00\x02\x0a\x1f\x90"
	const vip = "\x05\x01\xd0\x53\x00"
	const allocate = "\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00"
	const success = "\x53\x00\x00\x0a" + `{"code":0}`
	const ok = "\x05\x81" + success + "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
	for _, tt := range []struct {
		name, input, event, reply string
	}{
		{"probe", "", "probe", ""},
		{"vip", request(vip, `{"sid":"s"}`, allocate), "vip", "\x05\xd0" + success + "\x05\x00\x00\x01\xc6\x33\x64\x02\x00\x00"},
		{"domain", request(tcp, auth, dst), "tcp", ok},
		{"ip", request(tcp, ipAuth, dst), "tcp", ok},
		{"deny", request(tcp, auth, dst), "denied", "\x05\x81" + success + "\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"},
		{"wrong sid", request(vip, `{"sid":"x"}`, allocate), "", ""},
		{"bad vip", request(vip, `{"sid":"s"}`, dst), "", ""},
		{"bad length", tcp + "\xff\xff", "", ""},
		{"bad JSON", request(tcp, "{", dst), "", ""},
		{"wrong app", request(tcp, auth, dst), "", ""},
		{"wrong target", request(tcp, auth, dst[:9]+"\x91"), "", ""},
		{"unknown", "\x05\x01\x80\x53\x03", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := node{sid: "s", appID: "portal", deny: tt.name == "deny"}
			if tt.name == "wrong app" {
				n.appID = "other"
			}
			var reply bytes.Buffer
			event, err := n.handshake(bytes.NewBufferString(tt.input), &reply)
			if (err != nil) != (tt.event == "") || event != tt.event || reply.String() != tt.reply {
				t.Fatalf("event=%q error=%v reply=%x", event, err, reply.Bytes())
			}
		})
	}
}
