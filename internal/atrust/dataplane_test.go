// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
)

func testDNSQuery(id uint16) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:], id)
	binary.BigEndian.PutUint16(q[4:], 1)
	return q
}

func mockL3DNSServer(t *testing.T, server net.Conn, vip [4]byte, mutate func(pkt []byte) []byte) {
	t.Helper()
	defer server.Close()
	var head [5]byte
	if _, err := io.ReadFull(server, head[:]); err != nil {
		return
	}
	if _, err := readSizedPayload(server); err != nil {
		return
	}
	var tail [10]byte
	if _, err := io.ReadFull(server, tail[:]); err != nil {
		return
	}
	okJSON, _ := json.Marshal(map[string]any{"code": 0})
	resp := append([]byte{l3Version, 0xD0, 0x53, 0}, binary.BigEndian.AppendUint16(nil, uint16(len(okJSON)))...)
	resp = append(resp, okJSON...)
	resp = append(resp, l3Version, 0, 0, 1, vip[0], vip[1], vip[2], vip[3], 0, 0)
	if err := writeFull(server, resp); err != nil {
		return
	}
	var ah [2]byte
	if _, err := io.ReadFull(server, ah[:]); err != nil {
		return
	}
	if _, err := readSizedPayload(server); err != nil {
		return
	}
	tokJSON, _ := json.Marshal(map[string]any{"code": 0, "data": map[string]any{"connectToken": "tok"}})
	aresp := append([]byte{l3Version, cmdAuthResp, 0}, binary.BigEndian.AppendUint16(nil, uint16(len(tokJSON)))...)
	aresp = append(aresp, tokJSON...)
	if err := writeFull(server, aresp); err != nil {
		return
	}
	var dh [3]byte
	if _, err := io.ReadFull(server, dh[:]); err != nil {
		return
	}
	tok := make([]byte, dh[2])
	if _, err := io.ReadFull(server, tok); err != nil {
		return
	}
	var dt [3]byte
	if _, err := io.ReadFull(server, dt[:]); err != nil {
		return
	}
	pkt, err := readSizedPayload(server)
	if err != nil {
		return
	}
	// Swap src/dst IP and ports to build a valid UDP DNS reply.
	reply := bytes.Clone(pkt)
	copy(reply[12:16], pkt[16:20])
	copy(reply[16:20], pkt[12:16])
	copy(reply[20:22], pkt[22:24])
	copy(reply[22:24], pkt[20:22])
	reply[30] |= 0x80
	if mutate != nil {
		reply = mutate(reply)
	}
	out := append([]byte{l3Version, cmdDataResp}, binary.BigEndian.AppendUint16(nil, uint16(len(reply)))...)
	_ = writeFull(server, append(out, reply...))
}

func TestExchangeUDPDNSValidAndRejectedResponses(t *testing.T) {
	serverIP := netip.MustParseAddr("192.0.2.53")
	id := tunnelIdentity{username: "u", deviceID: "d", connectionID: "c"}
	q := testDNSQuery(0x1234)

	t.Run("valid", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		go mockL3DNSServer(t, server, [4]byte{10, 0, 0, 2}, nil)
		ans, err := exchangeUDPDNS(client, "sid", id, "app", serverIP, q)
		if err != nil {
			t.Fatalf("exchangeUDPDNS failed: %v", err)
		}
		if len(ans) != len(q) || binary.BigEndian.Uint16(ans[0:2]) != 0x1234 {
			t.Fatalf("unexpected DNS reply: %x", ans)
		}
	})

	for name, mutate := range map[string]func([]byte) []byte{
		"wrong_src_ip":  func(p []byte) []byte { p[12] ^= 1; return p },
		"wrong_dst_ip":  func(p []byte) []byte { p[16] ^= 1; return p },
		"wrong_srcport": func(p []byte) []byte { p[21] ^= 1; return p },
		"wrong_dstport": func(p []byte) []byte { p[23] ^= 1; return p },
		"wrong_txid":    func(p []byte) []byte { p[28] ^= 1; return p },
		"truncated":     func(p []byte) []byte { return p[:30] },
	} {
		t.Run(name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go mockL3DNSServer(t, server, [4]byte{10, 0, 0, 2}, mutate)
			if _, err := exchangeUDPDNS(client, "sid", id, "app", serverIP, q); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}
