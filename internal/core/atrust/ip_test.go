// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func TestReadIPTunnelResponses(t *testing.T) {
	auth := []byte(`{"code":0,"message":"OK"}`)
	response := []byte{0x05, 0xD0, 0x53, 0x00, byte(len(auth) >> 8), byte(len(auth))}
	response = append(response, auth...)
	response = append(response, 0x05, 0x00, 0x7F, 0x01, 10, 249, 8, 102, 0x00, 0x00)

	vip, err := readL3SessionReply(bytes.NewReader(response), true)
	if err != nil {
		t.Fatalf("readL3SessionReply() error = %v", err)
	}
	if got := vip.String(); got != "10.249.8.102" {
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
	if _, err := readL3SessionReply(bytes.NewReader(dual), true); err == nil {
		t.Fatal("dual-stack reply accepted by the IPv4-only handshake")
	}
	reader := bytes.NewReader(dual)
	vip, err := readL3SessionReply(reader, false)
	if err != nil || !vip.Equal(net.IPv4(192, 0, 2, 4)) {
		t.Fatalf("dual-stack reply = %v, %v", vip, err)
	}
	if reader.Len() != 0 {
		t.Fatalf("unread dual-stack VIP bytes = %d", reader.Len())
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

func TestInitialVIPFallback(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	for _, tt := range []struct {
		name, major string
		invalid     bool
		want        []string
	}{
		{"preferred first", "z", false, []string{"preferred:441", "first:441", "next:441"}},
		{"missing preferred", "missing", false, []string{"first:441", "next:441"}},
		{"invalid session", "z", true, []string{"preferred:441"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nodes := nodeSnapshot{major: tt.major, addresses: map[string]string{"z": "preferred:441", "a": "first:441", "b": "first:441", "c": "next:441"}}
			var tried []string
			dial := probeDialFunc(func(_ context.Context, _, addr string) (net.Conn, error) {
				tried = append(tried, addr)
				client, peer := net.Pipe()
				go func() {
					defer peer.Close()
					conn := tls.Server(peer, server.TLS)
					if _, err := conn.Read(make([]byte, 4096)); err != nil {
						return
					}
					payload := []byte(`{"code":0}`)
					if tt.invalid {
						payload = []byte(`{"code":10000004}`)
					}
					reply, _ := appendSizedPayload([]byte{5, 0xd0, 0x53, 0}, payload)
					if addr != "next:441" {
						reply = append(reply, 5, 1, 0, 1)
					} else {
						reply = append(reply, 5, 0, 0, 1, 10, 0, 0, 1, 0, 0)
					}
					_, _ = conn.Write(reply)
					_, _ = conn.Read(make([]byte, 1))
				}()
				return client, nil
			})
			vip, err := initialVIP(t.Context(), dial, &tls.Config{InsecureSkipVerify: true}, nodes, "sid")
			if !slices.Equal(tried, tt.want) || (tt.invalid && !errors.Is(err, auth.ErrSessionInvalid)) || (!tt.invalid && (err != nil || vip.String() != "10.0.0.1")) {
				t.Fatalf("tried %v, VIP %v, err %v", tried, vip, err)
			}
		})
	}
}

func TestInitialVIPSharedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		calls := 0
		dial := probeDialFunc(func(ctx context.Context, _, addr string) (net.Conn, error) {
			calls++
			select {
			case <-time.After(6 * time.Second):
				return nil, net.ErrClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		nodes := nodeSnapshot{addresses: map[string]string{"a": "a:441", "b": "b:441", "c": "c:441"}}
		_, err := initialVIP(t.Context(), dial, nil, nodes, "sid")
		if !errors.Is(err, context.DeadlineExceeded) || calls != 2 || time.Since(start) != 10*time.Second {
			t.Fatalf("calls=%d elapsed=%v err=%v", calls, time.Since(start), err)
		}
	})
}

func TestInitialVIPDeadlineIncludesTLSClose(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan struct{})
		defer close(done)
		start := time.Now()
		dial := probeDialFunc(func(context.Context, string, string) (net.Conn, error) {
			client, peer := net.Pipe()
			go func() {
				defer peer.Close()
				conn := tls.Server(peer, server.TLS)
				if _, err := conn.Read(make([]byte, 4096)); err != nil {
					return
				}
				// Ignore the client's close notification.
				<-done
			}()
			return client, nil
		})
		nodes := nodeSnapshot{addresses: map[string]string{"a": "a:441"}}
		_, err := initialVIP(ctx, dial, &tls.Config{InsecureSkipVerify: true}, nodes, "sid")
		if err == nil || time.Since(start) != time.Second {
			t.Fatalf("elapsed %v err %v", time.Since(start), err)
		}
	})
}
