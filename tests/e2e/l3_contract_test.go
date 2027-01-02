// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

//go:build e2e

package e2e

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const flowRequest = `{"sid":"s","appId":"l3","conntrackHash":17,"ip":{"atype":2048,"srcAddr":"198.51.100.2","srcPort":12345,"destAddr":"202.114.0.131","destPort":53,"protocol":17}}`

func TestL3Contract(t *testing.T) {
	v := &virtualCampus{sid: "s", host: "lab.test", record: func(string) {}}
	flow, token, reply, err := v.authorize([]byte(flowRequest))
	var got struct {
		Data struct {
			ConntrackHash uint64
			ConnectToken  string
		}
	}
	if err != nil || json.Unmarshal(reply, &got) != nil || got.Data.ConntrackHash != 17 || got.Data.ConnectToken != token || token == "" || flow.DestPort != 53 {
		t.Fatal("invalid auth reply", err)
	}
	if _, _, _, err := v.authorize([]byte(strings.Replace(flowRequest, "202.114.0.131", "192.0.2.99", 1))); err == nil {
		t.Error("unknown destination allowed")
	}
	if _, _, _, err := v.authorize([]byte(strings.Replace(flowRequest, `"protocol":17`, `"protocol":6`, 1))); err == nil {
		t.Fatal("L3 TCP allowed")
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("lab.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	data, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		mode    string
		drop    bool
		rcode   dnsmessage.RCode
		answers int
	}{
		{"", false, 0, 1}, {"udp-drop", true, 0, 0}, {"nxdomain", false, dnsmessage.RCodeNameError, 0}, {"multi", false, 0, 2},
	} {
		v.mode = tt.mode
		answer, err := v.answerDNS("202.114.0.131", "udp", data)
		if err != nil || (answer == nil) != tt.drop {
			t.Fatalf("%s: drop mismatch %v", tt.mode, err)
		}
		if tt.drop {
			continue
		}
		var msg dnsmessage.Message
		if msg.Unpack(answer) != nil || msg.ID != 7 || !msg.Response || msg.RCode != tt.rcode || len(msg.Answers) != tt.answers {
			t.Errorf("%s: %+v", tt.mode, msg)
		}
	}
}

// Exercise the wire responses independently of the release client's parser.
func TestL3Frames(t *testing.T) {
	auth := append(binary.BigEndian.AppendUint16([]byte{5, 0x13}, uint16(len(flowRequest))), flowRequest...)
	for _, tc := range []struct {
		name     string
		request  []byte
		response string
	}{
		{"heartbeat", []byte{5, 0x15, 0, 0}, "\x05\x95\x00\x00"},
		{"reject", auth, "\x05\x93\x01\x00\x11" + `{"code":10000004}`},
		{"wrong token", []byte{5, 0x14, 1, 'x', 0, 0, 1}, ""},
		{"unknown", []byte{5, 0xff}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &virtualCampus{sid: "s", mode: tc.name, record: func(string) {}}
			c, peer := net.Pipe()
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			done := make(chan error, 1)
			go func() { defer peer.Close(); done <- v.ServeL3(peer) }()
			if _, err := c.Write(tc.request); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(tc.response))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != tc.response {
				t.Fatalf("response %x: %v", got, err)
			}
			c.Close()
			select {
			case err := <-done:
				if (err == nil) != (tc.response != "") {
					t.Fatal("unexpected frame result", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("L3 server failed to stop")
			}
		})
	}
}
