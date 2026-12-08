// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func TestReadIPTunnelResponses(t *testing.T) {
	auth := []byte(`{"code":0,"message":"OK"}`)
	response := []byte{0x05, 0xD0, 0x53, 0x00, byte(len(auth) >> 8), byte(len(auth))}
	response = append(response, auth...)
	response = append(response, 0x05, 0x00, 0x7F, 0x01, 10, 249, 8, 102, 0x00, 0x00)

	ips, err := readL3SessionReply(bytes.NewReader(response), true)
	if err != nil {
		t.Fatalf("readL3SessionReply() error = %v", err)
	}
	if got := ips[0].String(); got != "10.249.8.102" {
		t.Fatalf("VIP = %s, want 10.249.8.102", got)
	}
}

func TestOperationalL3ReplyRequiresIPv4VIP(t *testing.T) {
	prefix := []byte{0x05, 0xD0, 0x53, 0x00, 0, 0, l3Version, 0x00, 0x00}
	ipv6 := net.ParseIP("2001:db8::1").To16()
	v6Only := append(append(bytes.Clone(prefix), 4), append(ipv6, 0, 0)...)
	if _, err := readL3SessionReply(bytes.NewReader(v6Only), false); err == nil {
		t.Fatal("IPv6-only reply became eligible for the IPv4 stack")
	}
	dual := append(bytes.Clone(prefix), 5, 192, 0, 2, 4)
	dual = append(dual, ipv6...)
	dual = append(dual, 0, 0)
	ips, err := readL3SessionReply(bytes.NewReader(dual), false)
	if err != nil || len(ips) != 2 || !ips[0].Equal(net.IPv4(192, 0, 2, 4)) || !ips[1].Equal(ipv6) {
		t.Fatalf("dual-stack reply = %v, %v", ips, err)
	}
}

func TestReadIPTunnelResponsesRejectsAuthStatusWithoutLosingFraming(t *testing.T) {
	auth := []byte(`{"code":1,"message":"denied"}`)
	response := []byte{0x05, 0xD0, 0x53, 0x81, byte(len(auth) >> 8), byte(len(auth))}
	response = append(response, auth...)
	reader := bytes.NewReader(response)

	_, err := readL3SessionReply(reader, true)
	if err == nil || !strings.Contains(err.Error(), "status 129") {
		t.Fatalf("readL3SessionReply() error = %v", err)
	}
	if reader.Len() != 0 {
		t.Fatalf("unread auth response bytes = %d", reader.Len())
	}
}

func TestIPAuthRequestUsesEncodedJSONLength(t *testing.T) {
	payload, err := json.Marshal(authRequestSID{Sid: `sid-with-"-quote`})
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	var frame bytes.Buffer
	if err := writeL3SessionRequest(&frame, `sid-with-"-quote`); err != nil {
		t.Fatal(err)
	}
	request := frame.Bytes()
	if got := int(binary.BigEndian.Uint16(request[5:7])); got != len(payload) {
		t.Fatalf("auth payload length = %d, want %d", got, len(payload))
	}
	if got := request[7 : 7+len(payload)]; string(got) != string(payload) {
		t.Fatalf("auth payload = %q, want %q", got, payload)
	}
	if got := request[7+len(payload):]; string(got) != string([]byte{0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) {
		t.Fatalf("VIP request = % X", got)
	}
}

func TestParseIPAuthResponseUsesResponseCode(t *testing.T) {
	tests := []struct {
		name       string
		response   string
		wantErrMsg string
	}{
		{name: "success without OK message", response: `{"code":0,"message":"Successful"}`},
		{name: "failed response containing OK", response: `{"code":73600007,"message":"NOT OK"}`, wantErrMsg: "code 73600007"},
		{name: "malformed response", response: `{"code":`, wantErrMsg: "failed to parse"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := parseTunnelAuthResponse("IP", []byte(test.response))
			if test.wantErrMsg == "" {
				if err != nil {
					t.Fatalf("parseIPAuthResponse() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErrMsg) {
				t.Fatalf("parseIPAuthResponse() error = %v, want message %q", err, test.wantErrMsg)
			}
		})
	}
}

func TestRejectedIPFramePreservesSessionInvalid(t *testing.T) {
	payload := []byte(`{"code":10000004}`)
	frame := append([]byte{0x05, 0xd0, 0x53, 0x81, 0, byte(len(payload))}, payload...)
	_, err := readL3SessionReply(bytes.NewReader(frame), true)
	if !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("readL3SessionReply = %v", err)
	}
}
