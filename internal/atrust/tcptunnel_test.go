// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust/auth"
)

func TestTCPTunnelReadDecodesDownstreamFramesAcrossBufferSizes(t *testing.T) {
	for _, bufferSize := range []int{2, 5, 16} {
		t.Run(fmt.Sprintf("buffer_%d", bufferSize), func(t *testing.T) {
			payload := []byte("hello")
			frame := append([]byte{0x01, 0x00, 0x00, byte(len(payload))}, payload...)
			conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(frame))}
			var got []byte
			buf := make([]byte, bufferSize)
			for len(got) < len(payload) {
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatalf("Read() error = %v", err)
				}
				got = append(got, buf[:n]...)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("Read() payload = %q, want %q", got, payload)
			}
		})
	}
}

func TestTCPTunnelReadReturnsEOFForServerCloseFrame(t *testing.T) {
	for _, frame := range [][]byte{
		{0x01, 0x01, 0x00, 0x00},
		{0x01, 0x01, 0x30, 0x30},
		{0x01, 0x01, 0x12, 0x34},
	} {
		conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(frame))}
		if n, err := conn.Read(make([]byte, 16)); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("Read(% X) = (%d, %v), want (0, io.EOF)", frame, n, err)
		}
	}
}

func TestTCPTunnelReadEmptyDoesNotConsumeFrame(t *testing.T) {
	frame := []byte{0x01, 0x00, 0x00, 0x03, 'a', 'b', 'c'}
	conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(frame))}

	n, err := conn.Read(nil)
	if err != nil {
		t.Fatalf("Read(nil) error = %v", err)
	}
	if n != 0 {
		t.Fatalf("Read(nil) = %d, want 0", n)
	}

	buf := make([]byte, 3)
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if n != len(buf) || string(buf) != "abc" {
		t.Fatalf("Read() = %d, %q; want 3, %q", n, buf, "abc")
	}
}

func TestTCPTunnelReadRejectsUnknownFrame(t *testing.T) {
	conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader([]byte{0x02, 0x00, 0x00, 0x00}))}
	if _, err := conn.Read(make([]byte, 16)); err == nil || !strings.Contains(err.Error(), "unexpected TCP tunnel data frame header") {
		t.Fatalf("Read() error = %v", err)
	}
}

func TestWaitForTCPConnectPreservesBufferedDownstreamData(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	payload := []byte("HTTP/1.1 200 OK\r\n")
	serverErrCh := make(chan error, 1)
	go func() {
		response := append([]byte{0x05, 0x81, 0x53, 0x00, 0x00, 0x21}, []byte(`{"code":0,"message":"Successful"}`)...)
		if _, err := server.Write(response); err != nil {
			serverErrCh <- err
			return
		}
		statusAndPayload := append([]byte{0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x1F, 0x90, 0x01, 0x00, 0x00, byte(len(payload))}, payload...)
		_, err := server.Write(statusAndPayload)
		serverErrCh <- err
	}()

	reader := bufio.NewReader(client)
	if err := waitForTCPConnect(context.Background(), client, reader); err != nil {
		t.Fatalf("waitForTCPConnect() error = %v", err)
	}
	conn := &tcpTunnelConn{reader: reader}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("Read() payload = %q, want %q", got, payload)
	}
	if err := <-serverErrCh; err != nil {
		t.Fatalf("server exchange failed: %v", err)
	}
}

func TestReadSOCKS5ConnectReplyReturnsReuseFlag(t *testing.T) {
	reply := []byte{0x05, 0x00, 0x01, 0x01, 10, 249, 8, 102, 0x01, 0xBB}
	_, reuse, err := readBound(bufio.NewReader(bytes.NewReader(reply)), false)
	if err != nil {
		t.Fatalf("readBound() error = %v", err)
	}
	if !reuse {
		t.Fatal("readBound() reuse = false, want true")
	}

	reply[2] = 0x00
	_, reuse, err = readBound(bufio.NewReader(bytes.NewReader(reply)), false)
	if err != nil {
		t.Fatalf("readBound(non-reuse) error = %v", err)
	}
	if reuse {
		t.Fatal("readBound() reuse = true, want false")
	}
}

func TestTCPTunnelWriteEncodesUpstreamFrame(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	payload := []byte("GET / HTTP/1.1\r\n\r\n")
	serverResult := make(chan []byte, 1)
	go func() {
		got := make([]byte, 4+len(payload))
		if _, err := io.ReadFull(server, got); err != nil {
			serverResult <- nil
			return
		}
		serverResult <- got
	}()

	conn := &tcpTunnelConn{Conn: client}
	n, err := conn.Write(payload)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write() length = %d, want %d", n, len(payload))
	}
	want := append([]byte{0x01, 0x00, 0x00, byte(len(payload))}, payload...)
	if got := <-serverResult; !bytes.Equal(got, want) {
		t.Fatalf("upstream frame = % X, want % X", got, want)
	}
}

func TestTCPTunnelWriteEmptyDoesNotSendFrame(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}

	n, err := conn.Write(nil)
	if err != nil {
		t.Fatalf("Write(nil) error = %v", err)
	}
	if n != 0 {
		t.Fatalf("Write(nil) = %d, want 0", n)
	}
	if underlying.Len() != 0 {
		t.Fatalf("Write(nil) sent %d bytes, want none", underlying.Len())
	}
}

func TestTCPTunnelWriteSplitsOversizedPayload(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, 0x10000)
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}

	n, err := conn.Write(payload)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write() = %d, want %d", n, len(payload))
	}

	encoded := underlying.Bytes()
	firstFrameSize := 4 + 0xFFFF
	if len(encoded) != firstFrameSize+5 {
		t.Fatalf("encoded length = %d, want %d", len(encoded), firstFrameSize+5)
	}
	if got := encoded[:4]; !bytes.Equal(got, []byte{0x01, 0x00, 0xFF, 0xFF}) {
		t.Fatalf("first frame header = % X", got)
	}
	if got := encoded[firstFrameSize : firstFrameSize+4]; !bytes.Equal(got, []byte{0x01, 0x00, 0x00, 0x01}) {
		t.Fatalf("second frame header = % X", got)
	}
	decoded := append([]byte(nil), encoded[4:firstFrameSize]...)
	decoded = append(decoded, encoded[firstFrameSize+4:]...)
	if !bytes.Equal(decoded, payload) {
		t.Fatal("split frames did not preserve payload")
	}
}

func TestTCPTunnelConcurrentWritesPreserveFrameBoundaries(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}
	payloads := [][]byte{
		bytes.Repeat([]byte{'a'}, 0x10000),
		bytes.Repeat([]byte{'b'}, 0x10000),
	}

	var wg sync.WaitGroup
	for _, payload := range payloads {
		payload := payload
		wg.Add(1)
		go func() {
			defer wg.Done()
			if n, err := conn.Write(payload); err != nil || n != len(payload) {
				t.Errorf("Write() = %d, %v; want %d, nil", n, err, len(payload))
			}
		}()
	}
	wg.Wait()

	encoded := underlying.Bytes()
	var decoded []byte
	for len(encoded) > 0 {
		if len(encoded) < 4 || encoded[0] != 0x01 || encoded[1] != 0x00 {
			t.Fatal("invalid frame header")
		}
		length := int(binary.BigEndian.Uint16(encoded[2:4]))
		if len(encoded) < 4+length {
			t.Fatalf("truncated frame length %d", length)
		}
		decoded = append(decoded, encoded[4:4+length]...)
		encoded = encoded[4+length:]
	}
	wantAB := append(append([]byte(nil), payloads[0]...), payloads[1]...)
	wantBA := append(append([]byte(nil), payloads[1]...), payloads[0]...)
	if !bytes.Equal(decoded, wantAB) && !bytes.Equal(decoded, wantBA) {
		t.Fatal("concurrent writes were interleaved")
	}
}

type recordingConn struct {
	bytes.Buffer
	closed      bool
	writeClosed bool
}

func (c *recordingConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *recordingConn) Close() error                     { c.closed = true; return nil }
func (c *recordingConn) LocalAddr() net.Addr              { return nil }
func (c *recordingConn) RemoteAddr() net.Addr             { return nil }
func (c *recordingConn) SetDeadline(time.Time) error      { return nil }
func (c *recordingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordingConn) SetWriteDeadline(time.Time) error { return nil }
func (c *recordingConn) CloseWrite() error                { c.writeClosed = true; return nil }

func TestTCPTunnelCloseClosesTransport(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying, reuse: true}

	if err := conn.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !underlying.closed {
		t.Fatal("Close() did not close the underlying connection")
	}
	if underlying.Len() != 0 {
		t.Fatal("full close attempted to write to the transport")
	}
}

func TestTCPTunnelHalfCloseUsesProtocolFrame(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying, reuse: true}

	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite() error = %v", err)
	}
	if underlying.writeClosed {
		t.Fatal("reusable tunnel half-closed the underlying transport")
	}
	if got, want := underlying.Bytes(), []byte{0x01, 0x01, 0x00, 0x00}; !bytes.Equal(got, want) {
		t.Fatalf("CloseWrite() wrote % X, want % X", got, want)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite() error = %v", err)
	}
	if underlying.Len() != 4 {
		t.Fatalf("second CloseWrite() sent another frame: % X", underlying.Bytes())
	}
}

func TestTCPTunnelNonReuseHalfCloseUsesTransport(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}

	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite() error = %v", err)
	}
	if !underlying.writeClosed {
		t.Fatal("CloseWrite() did not half-close the non-reusable transport")
	}
	if underlying.Len() != 0 {
		t.Fatalf("CloseWrite() wrote a QConn close frame for non-reusable transport: % X", underlying.Bytes())
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("second CloseWrite() error = %v", err)
	}
}

func TestTCPTunnelHandshakeDeadline(t *testing.T) {
	for _, timeout := range []time.Duration{2 * time.Second, time.Minute} {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		parent, _ := ctx.Deadline()
		start := time.Now()
		dp := &DataPlane{ctx: t.Context(), setup: TransportSetup{
			current: func() gatewaySnapshot {
				return gatewaySnapshot{nodes: nodeSnapshot{addresses: map[string]string{"group": "node:441"}}}
			},
			dialer: probeDialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
				got, ok := ctx.Deadline()
				earliest := start.Add(tcpTunnelHandshakeTimeout)
				latest := time.Now().Add(tcpTunnelHandshakeTimeout)
				if timeout < tcpTunnelHandshakeTimeout {
					earliest, latest = parent, parent
				}
				if !ok || got.Before(earliest) || got.After(latest) {
					t.Fatalf("unexpected handshake deadline %v for parent deadline %v", got, parent)
				}
				return nil, net.ErrClosed
			}),
		}}
		_, err := dp.DialTCP(ctx, netip.MustParseAddrPort("192.0.2.1:443"), TCPRoute{AppID: "app", NodeGroupID: "group"})
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("did not reach dialer: %v", err)
		}
	}
}

func TestTCPTunnelReadFrameBoundariesAndTruncation(t *testing.T) {
	wire := []byte{1, 0, 0, 0, 1, 0, 0, 2, 'a', 'b', 1, 0, 0, 1, 'c', 1, 0, 0, 5, 'd'}
	conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(wire))}
	got, err := io.ReadAll(conn)
	if string(got) != "abcd" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read = %q, %v", got, err)
	}
}

func TestParseTCPTunnelAuthResponse(t *testing.T) {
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
			err := parseTunnelAuthResponse("TCP", []byte(test.response))
			if test.wantErrMsg == "" {
				if err != nil {
					t.Fatalf("parseTCPTunnelAuthResponse() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErrMsg) {
				t.Fatalf("parseTCPTunnelAuthResponse() error = %v, want message %q", err, test.wantErrMsg)
			}
		})
	}
}

func TestMarshalTCPTunnelAuthRequestPreservesSignedJSONBytes(t *testing.T) {
	request := authRequest{
		SID: "sid\"\\\n", AppID: "app\"\\<>&", URL: "tcp://host\n:443",
		DeviceID: "device", UserName: "user\"\\\n\u2026", ConnectionID: "connection",
		ProcHash: "hash", Lang: "en-US", DestAddr: "host:443", DestIP: "192.0.2.1",
		Env: l3AuthEnv,
	}
	key := []byte("test-signing-key")
	data, err := marshalSignedAuth(request, key)
	if err != nil {
		t.Fatal(err)
	}
	var signed authRequest
	if err := json.Unmarshal(data, &signed); err != nil {
		t.Fatal(err)
	}
	sig := signed.XRequestSig
	signed.XRequestSig = ""
	unsigned, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if sig != auth.Signature(key, unsigned) {
		t.Fatal("tcp tunnel signature does not cover canonical unsigned JSON")
	}
	signed.XRequestSig = sig
	want, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, want) {
		t.Fatalf("encoded tcp request changed:\n got %s\nwant %s", data, want)
	}
}

func TestMarshalTCPTunnelAuthRequestEscapesFieldsAndSignsUnsignedJSON(t *testing.T) {
	request := authRequest{
		SID: "sid", AppID: "app", UserName: "user\\\"name", DestIP: "10.75.11.237",
	}
	signKey := []byte("test-signing-key")
	data, err := marshalSignedAuth(request, signKey)
	if err != nil {
		t.Fatalf("marshalSignedAuth() error = %v", err)
	}
	var decoded authRequest
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("generated auth request is invalid JSON: %v", err)
	}
	if decoded.UserName != request.UserName {
		t.Fatalf("decoded username = %q, want %q", decoded.UserName, request.UserName)
	}
	if decoded.DestIP != request.DestIP {
		t.Fatalf("decoded destIP = %q, want %q", decoded.DestIP, request.DestIP)
	}
	sig := decoded.XRequestSig
	decoded.XRequestSig = ""
	unsigned, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if want := auth.Signature(signKey, unsigned); sig != want {
		t.Fatalf("signature = %q, want %q", sig, want)
	}
}

func TestTCPTunnelAuthDestinationsMatchResourceType(t *testing.T) {
	addr := netip.MustParseAddrPort("10.75.11.237:443")
	for _, test := range []struct {
		name         string
		domain       string
		addrPretend  bool
		wantDestAddr string
		wantDestIP   string
		wantHost     string
	}{
		{name: "IP resource", wantDestAddr: "10.75.11.237:443", wantHost: "10.75.11.237"},
		{name: "analyzed domain resource", domain: "service.internal", wantDestAddr: "service.internal:443", wantDestIP: "10.75.11.237", wantHost: "10.75.11.237"},
		{name: "pretend domain resource", domain: "service.internal", addrPretend: true, wantDestAddr: "service.internal:443", wantHost: "service.internal"},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, destAddr, destIP := tcpTunnelDestinations(addr, TCPRoute{Host: test.domain, AddrPretend: test.addrPretend})
			if destAddr != test.wantDestAddr || destIP != test.wantDestIP {
				t.Fatalf("destinations = (%q, %q), want (%q, %q)", destAddr, destIP, test.wantDestAddr, test.wantDestIP)
			}
			if host != test.wantHost {
				t.Fatalf("destination host = %q, want %q", host, test.wantHost)
			}
		})
	}
}

func TestTCPTunnelAuthRequestOmitsEmptyDestIP(t *testing.T) {
	data, err := json.Marshal(fields{"destAddr": "10.75.11.237:443"})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["destIP"]; ok {
		t.Fatalf("empty destIP was serialized: %s", data)
	}
}

func TestEncodeTCPTunnelAuthLengthRejectsOverflow(t *testing.T) {
	encoded, err := appendSizedPayload(nil, make([]byte, 0xFFFF))
	if err != nil {
		t.Fatalf("encodeTCPTunnelAuthLength() error = %v", err)
	}
	if got := binary.BigEndian.Uint16(encoded[:]); got != 0xFFFF {
		t.Fatalf("encoded length = %d, want %d", got, 0xFFFF)
	}
	if _, err := appendSizedPayload(nil, make([]byte, 0x10000)); err == nil {
		t.Fatal("encodeTCPTunnelAuthLength() accepted an overflowing length")
	}
}

type shortWriter struct{}

func (shortWriter) Write(data []byte) (int, error) {
	return len(data) - 1, nil
}

func TestWriteTCPTunnelHandshakeMessageRejectsShortWrite(t *testing.T) {
	err := writeFull(shortWriter{}, []byte{1, 2, 3})
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeFull() error = %v, want io.ErrShortWrite", err)
	}
}

func TestWriteTCPTunnelInitialMessagesSelectsWireHandshake(t *testing.T) {
	initMsg := []byte("init")
	destMsg := []byte("dest")
	var got bytes.Buffer
	if err := writeFull(&got, append(initMsg, destMsg...)); err != nil {
		t.Fatal(err)
	}
	if got.String() != "initdest" {
		t.Fatalf("wire handshake = %q, want initdest", got.String())
	}
}

func TestEncodeTCPTunnelDestinationCopiesZeroRTTToRSV(t *testing.T) {
	for _, test := range []struct {
		name    string
		zeroRTT bool
		rsv     byte
	}{
		{name: "disabled", zeroRTT: false, rsv: 0},
		{name: "enabled", zeroRTT: true, rsv: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			want := []byte{0x05, 0x01, test.rsv, 0x01, 10, 75, 11, 237, 0x00, 0x50}
			got, err := encodeTCPTunnelDestination("10.75.11.237", 80, test.zeroRTT)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("destination = % x, want % x", got, want)
			}
		})
	}
}

func TestEncodeTCPTunnelDestinationDetectsHostType(t *testing.T) {
	for _, test := range []struct {
		name string
		host string
		want []byte
	}{
		{name: "IPv4", host: "10.0.0.1", want: []byte{0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x01, 0xBB}},
		{name: "IPv6", host: "2001:db8::1", want: append(append([]byte{0x05, 0x01, 0x00, 0x04}, net.ParseIP("2001:db8::1").To16()...), 0x01, 0xBB)},
		{name: "domain", host: "service.internal", want: append(append([]byte{0x05, 0x01, 0x00, 0x03, 16}, "service.internal"...), 0x01, 0xBB)},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := encodeTCPTunnelDestination(test.host, 443, false)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, test.want) {
				t.Fatalf("destination = % x, want % x", got, test.want)
			}
		})
	}
}

func TestEncodeTCPTunnelDestinationValidatesDomainLength(t *testing.T) {
	host := strings.Repeat("a", 255)
	got, err := encodeTCPTunnelDestination(host, 80, false)
	if err != nil {
		t.Fatal(err)
	}
	if got[3] != 0x03 || got[4] != 255 || string(got[5:260]) != host || binary.BigEndian.Uint16(got[260:]) != 80 {
		t.Fatal("maximum-length domain did not encode correctly")
	}
	for _, invalid := range []string{"", host + "a"} {
		if _, err := encodeTCPTunnelDestination(invalid, 80, false); err == nil {
			t.Fatalf("accepted unencodable hostname length %d", len(invalid))
		}
	}
}

func TestWaitForTCPConnectHandlesSplitResponse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	serverErrCh := make(chan error, 1)
	go func() {
		responseJSON := []byte(`{"code":0,"message":"Successful"}`)
		response := append([]byte{0x05, 0x81, 0x53, 0x00, 0x00, byte(len(responseJSON))}, responseJSON...)
		response = append(response, 0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x01, 0xBB)
		for _, b := range response {
			if _, err := server.Write([]byte{b}); err != nil {
				serverErrCh <- err
				return
			}
		}
		serverErrCh <- nil
	}()
	if err := waitForTCPConnect(context.Background(), client, bufio.NewReader(client)); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErrCh; err != nil {
		t.Fatal(err)
	}
}

func TestWaitForTCPConnectRequiresExactlyOneServerHello(t *testing.T) {
	responseJSON := []byte(`{"code":0,"message":"Successful"}`)
	authResponse := append([]byte{0x53, 0x00, 0x00, byte(len(responseJSON))}, responseJSON...)
	connectReply := []byte{0x05, 0x00, 0x00, 0x01, 10, 0, 0, 1, 0x01, 0xBB}

	for _, test := range []struct {
		name    string
		prefix  []byte
		wantErr string
	}{
		{name: "missing", wantErr: "unexpected tcp tunnel server hello: 53 00"},
		{name: "duplicated", prefix: []byte{0x05, 0x81, 0x05, 0x81}, wantErr: "unexpected tcp tunnel auth response: 05 81"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := append(append(append([]byte(nil), test.prefix...), authResponse...), connectReply...)
			if test.name == "missing" {
				response = append(append([]byte(nil), authResponse...), connectReply...)
			}
			err := waitForTCPConnect(context.Background(), &recordingConn{}, bufio.NewReader(bytes.NewReader(response)))
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("waitForTCPConnect() error = %v, want %q", err, test.wantErr)
			}
		})
	}
}

func TestConnectReplyParserPreservesFollowingPayload(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	payload := []byte("HTTP/1.1 200 OK\r\n")
	serverErrCh := make(chan error, 1)
	go func() {
		responseJSON := []byte(`{"code":0,"message":"Successful"}`)
		response := []byte{0x05, 0x81, 0x53, 0x00, 0x00, byte(len(responseJSON))}
		response = append(response, responseJSON...)
		response = append(response, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}...)
		response = append(response, payload...)
		_, err := server.Write(response)
		serverErrCh <- err
	}()

	reader := bufio.NewReader(client)
	reuse, err := readTCPConnectReply(t.Context(), reader)
	if err != nil {
		t.Fatal(err)
	}
	if reuse {
		t.Fatal("captured SOCKS5 reply unexpectedly enabled reuse")
	}
	tunnelConn := &tcpTunnelConn{Conn: client, reader: reader, raw: true}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tunnelConn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("raw payload = %q, want %q", got, payload)
	}
	if err := <-serverErrCh; err != nil {
		t.Fatal(err)
	}
}

func TestResolveServerVersionInfoUsesValidatedSource(t *testing.T) {
	cached := []byte("cached")
	fetched := []byte("fetched")
	if got, err := resolveServerVersionInfo(cached, fetched, nil); err != nil || !bytes.Equal(got, fetched) {
		t.Fatalf("successful refresh = %q, %v; want fetched", got, err)
	}
	if got, err := resolveServerVersionInfo(cached, nil, errors.New("offline")); err != nil || !bytes.Equal(got, cached) {
		t.Fatalf("failed refresh = %q, %v; want cached", got, err)
	}
	if _, err := resolveServerVersionInfo(nil, nil, errors.New("offline")); err == nil || !strings.Contains(err.Error(), "failed to acquire") {
		t.Fatalf("missing manifest error = %v", err)
	}
}

func TestTCPTunnelRawDataPath(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{
		Conn:   underlying,
		reader: bufio.NewReader(bytes.NewReader([]byte("response"))),
		raw:    true,
	}

	buf := make([]byte, 3)
	var got []byte
	for {
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if string(got) != "response" {
		t.Fatalf("raw read = %q, want response", got)
	}
	if n, err := conn.Write([]byte("request")); err != nil || n != len("request") {
		t.Fatalf("raw Write() = %d, %v", n, err)
	}
	if underlying.String() != "request" {
		t.Fatalf("raw wire write = %q, want request", underlying.String())
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !underlying.writeClosed {
		t.Fatal("raw CloseWrite() did not half-close the transport")
	}
}

func runTCPConnectExchange(t *testing.T, status byte) error {
	t.Helper()

	client, server := net.Pipe()
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	serverErrCh := make(chan error, 1)
	go func() {
		setupResponse := append([]byte{0x05, 0x81, 0x53, 0x00, 0x00, 0x21}, []byte(`{"code":0,"message":"Successful"}`)...)
		for _, value := range setupResponse {
			if _, err := server.Write([]byte{value}); err != nil {
				serverErrCh <- err
				return
			}
		}

		reply := []byte{0x05, status, 0x00, 0x01}
		if status == 0x00 {
			reply = append(reply, 10, 0, 0, 1, 0x1F, 0x90)
		}
		_, err := server.Write(reply)
		serverErrCh <- err
	}()

	err := waitForTCPConnect(context.Background(), client, bufio.NewReader(client))
	if serverErr := <-serverErrCh; serverErr != nil {
		t.Fatalf("server exchange failed: %v", serverErr)
	}
	return err
}

func readTCPConnectReply(_ context.Context, reader *bufio.Reader) (bool, error) {
	var hello, authHeader [2]byte
	if _, err := io.ReadFull(reader, hello[:]); err != nil {
		return false, err
	}
	if hello != [2]byte{0x05, 0x81} {
		return false, fmt.Errorf("unexpected tcp tunnel server hello: %02X %02X", hello[0], hello[1])
	}
	if _, err := io.ReadFull(reader, authHeader[:]); err != nil {
		return false, err
	}
	if authHeader != [2]byte{0x53, 0x00} {
		return false, fmt.Errorf("unexpected tcp tunnel auth response: %02X %02X", authHeader[0], authHeader[1])
	}
	resp, err := readSizedPayload(reader)
	if err != nil {
		return false, err
	}
	if err := parseTunnelAuthResponse("TCP", resp); err != nil {
		return false, err
	}
	_, reuse, err := readBound(reader, false)
	return reuse, err
}

func waitForTCPConnect(ctx context.Context, conn net.Conn, reader *bufio.Reader) error {
	return withHandshakeDeadline(ctx, conn, func() error {
		_, err := readTCPConnectReply(ctx, reader)
		return err
	})
}

func TestWaitForTCPConnectStatus(t *testing.T) {
	tests := []struct {
		name       string
		status     byte
		wantErrMsg string
	}{
		{name: "connected", status: 0x00},
		{name: "server failure", status: 0x01, wantErrMsg: "tcp tunnel server failure"},
		{name: "not allowed", status: 0x02, wantErrMsg: "tcp tunnel connection not allowed"},
		{name: "network unreachable", status: 0x03, wantErrMsg: "network is unreachable"},
		{name: "host unreachable", status: 0x04, wantErrMsg: "host is unreachable"},
		{name: "refused", status: 0x05, wantErrMsg: "connection refused"},
		{name: "TTL expired", status: 0x06, wantErrMsg: "tcp tunnel TTL expired"},
		{name: "command unsupported", status: 0x07, wantErrMsg: "tcp tunnel command not supported"},
		{name: "address type unsupported", status: 0x08, wantErrMsg: "tcp tunnel address type not supported"},
		{name: "unknown", status: 0xff, wantErrMsg: "tcp tunnel connect failed with status 0xFF"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := runTCPConnectExchange(t, test.status)
			if test.wantErrMsg == "" {
				if err != nil {
					t.Fatalf("waitForTCPConnect() error = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantErrMsg) {
				t.Fatalf("waitForTCPConnect() error = %v, want message %q", err, test.wantErrMsg)
			}
			if errors.Is(err, ErrTCPTunnelConnectionNotAllowed) != (test.status == 0x02) {
				t.Fatalf("unexpected denial classification for status %#x: %v", test.status, err)
			}
		})
	}
}

type signalingReader struct {
	io.Reader
	once    sync.Once
	started chan struct{}
}

func (r *signalingReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	return r.Reader.Read(p)
}

func TestWaitForTCPConnectHonorsContextCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	started := make(chan struct{})
	reader := bufio.NewReader(&signalingReader{Reader: client, started: started})
	ctx, cancel := context.WithCancel(context.Background())
	resultCh := make(chan error, 1)
	go func() {
		resultCh <- waitForTCPConnect(ctx, client, reader)
	}()

	<-started
	cancel()
	if err := <-resultCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("waitForTCPConnect() error = %v, want context.Canceled", err)
	}
}

func TestWaitForTCPConnectRejectsMalformedResponse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	go func() {
		_, _ = server.Write([]byte{0x01, 0x00})
	}()

	err := waitForTCPConnect(context.Background(), client, bufio.NewReader(client))
	if err == nil || !strings.Contains(err.Error(), "unexpected tcp tunnel server hello: 01 00") {
		t.Fatalf("waitForTCPConnect() error = %v", err)
	}
}

func TestDialTCPUsesSelectedRoute(t *testing.T) {
	atrustClient := &DataPlane{}
	addr := netip.MustParseAddrPort("10.0.0.1:443")
	_, err := atrustClient.DialTCP(context.Background(), addr, TCPRoute{AppID: "selected", NodeGroupID: "selected-node"})
	if err == nil || !strings.Contains(err.Error(), "selected-node") {
		t.Fatalf("selected node error = %v", err)
	}
	_, err = atrustClient.DialTCP(context.Background(), addr, TCPRoute{})
	if !errors.Is(err, ErrResourceNotFound) {
		t.Fatalf("empty route error = %v", err)
	}
}

type writeSignalConn struct {
	net.Conn
	writing chan struct{}
}

func (c *writeSignalConn) Write(p []byte) (int, error) {
	close(c.writing)
	return c.Conn.Write(p)
}

func TestTCPTunnelFullCloseInterruptsWrite(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	underlying := &writeSignalConn{Conn: local, writing: make(chan struct{})}
	conn := &tcpTunnelConn{Conn: underlying, reuse: true}
	wrote := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte{1})
		wrote <- err
	}()
	<-underlying.writing
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited for the blocked writer")
	}
	if err := <-wrote; err == nil {
		t.Fatal("blocked write succeeded on a closed transport")
	}
}

func TestTCPHandshakeRejectionChecksTarget(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	temp := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, temp, temp, pub, priv)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name   string
		change func(*Control)
	}{
		{"current", nil},
		{"new SID", func(c *Control) { c.setSessionSID("new", nil) }},
		{"new node", func(c *Control) {
			c.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "new.example:441"}})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := NewControl(ControlOptions{})
			c.setSessionSID("old", nil)
			defer c.Close()
			c.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "old.example:441"}})
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
			go func() {
				defer peer.Close()
				if _, err := server.Read(make([]byte, 4096)); err != nil {
					return
				}
				if tt.change != nil {
					tt.change(c)
				}
				msg, _ := appendSizedPayload([]byte{5, 0x81, 0x53, 0}, []byte(`{"code":75500002}`))
				_, _ = server.Write(msg)
			}()
			dp := NewDataPlane(t.Context(), &TransportSetup{
				current: c.snapshot, tunnelTLS: c.tunnelTLSConfig(),
				dialer: probeDialFunc(func(context.Context, string, string) (net.Conn, error) { return client, nil }),
			})
			defer dp.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			_, err := dp.DialTCP(ctx, netip.MustParseAddrPort("192.0.2.1:443"), TCPRoute{AppID: "app", NodeGroupID: "group"})
			if !errors.Is(err, auth.ErrSessionInvalid) {
				t.Fatalf("handshake error = %v", err)
			}
			if c.Context().Err() != nil {
				t.Fatal("transport canceled control directly")
			}
			if cause := context.Cause(dp.ctx); errors.Is(cause, auth.ErrSessionInvalid) != (tt.change == nil) {
				t.Fatalf("session cause = %v", cause)
			}
		})
	}
}

func TestTCPTunnelReadFromEncodesFramesWithoutChangingPayload(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5A}, 0x10001)
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}

	n, err := conn.ReadFrom(bytes.NewReader(payload))
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("ReadFrom() = %d, %v; want %d, nil", n, err, len(payload))
	}
	encoded := underlying.Bytes()
	first := 4 + 0xFFFF
	if len(encoded) != first+4+2 {
		t.Fatalf("encoded length = %d, want %d", len(encoded), first+4+2)
	}
	if !bytes.Equal(encoded[:4], []byte{1, 0, 0xFF, 0xFF}) || !bytes.Equal(encoded[first:first+4], []byte{1, 0, 0, 2}) {
		t.Fatal("ReadFrom() did not split frames at the protocol limit")
	}
	decoded := append([]byte(nil), encoded[4:first]...)
	decoded = append(decoded, encoded[first+4:]...)
	if !bytes.Equal(decoded, payload) {
		t.Fatal("ReadFrom() changed payload")
	}
}

func TestTCPTunnelReadFromConcurrentWithWritePreservesFrames(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}
	readPayload := bytes.Repeat([]byte{'a'}, 0x18000)
	writePayload := bytes.Repeat([]byte{'b'}, 0x18000)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if n, err := conn.ReadFrom(bytes.NewReader(readPayload)); err != nil || n != int64(len(readPayload)) {
			t.Errorf("ReadFrom() = %d, %v", n, err)
		}
	}()
	go func() {
		defer wg.Done()
		if n, err := conn.Write(writePayload); err != nil || n != len(writePayload) {
			t.Errorf("Write() = %d, %v", n, err)
		}
	}()
	wg.Wait()
	encoded := underlying.Bytes()
	for len(encoded) > 0 {
		if len(encoded) < 4 || encoded[0] != 1 || encoded[1] != 0 {
			t.Fatal("invalid frame header")
		}
		length := int(binary.BigEndian.Uint16(encoded[2:4]))
		if length == 0 || len(encoded) < 4+length {
			t.Fatalf("invalid frame length %d", length)
		}
		payload := encoded[4 : 4+length]
		for _, b := range payload {
			if b != payload[0] {
				t.Fatal("concurrent writes interleaved payloads")
			}
		}
		encoded = encoded[4+length:]
	}
}

func TestTCPTunnelReadFromEmptyAndRaw(t *testing.T) {
	underlying := &recordingConn{}
	conn := &tcpTunnelConn{Conn: underlying}
	if n, err := conn.ReadFrom(bytes.NewReader(nil)); err != nil || n != 0 || underlying.Len() != 0 {
		t.Fatalf("empty ReadFrom() = %d, %v, encoded=%d", n, err, underlying.Len())
	}
	raw := &tcpTunnelConn{Conn: underlying, raw: true}
	if n, err := raw.ReadFrom(strings.NewReader("abc")); err != nil || n != 3 || underlying.String() != "abc" {
		t.Fatalf("raw ReadFrom() = %d, %v, encoded=%q", n, err, underlying.String())
	}
}

func TestTCPTunnelWriteToStreamsDecodedFrames(t *testing.T) {
	wire := []byte{1, 0, 0, 0, 1, 0, 0, 2, 'a', 'b', 1, 0, 0, 1, 'c', 1, 1, 0, 0}
	conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(wire))}
	var out bytes.Buffer
	n, err := conn.WriteTo(&out)
	if err != nil || n != 3 || out.String() != "abc" {
		t.Fatalf("WriteTo() = %d, %v, %q", n, err, out.String())
	}
}

func TestTCPTunnelWriteToPreservesTruncationAndRaw(t *testing.T) {
	wire := []byte{1, 0, 0, 0, 1, 0, 0, 2, 'a', 'b', 1, 0, 0, 1, 'c', 1, 0, 0, 5, 'd'}
	conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(wire))}
	var out bytes.Buffer
	n, err := conn.WriteTo(&out)
	if n != 4 || out.String() != "abcd" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated WriteTo() = %d, %v, %q", n, err, out.String())
	}
	raw := &tcpTunnelConn{Conn: &recordingConn{}, reader: bufio.NewReader(strings.NewReader("raw")), raw: true}
	out.Reset()
	if n, err := raw.WriteTo(&out); err != nil || n != 3 || out.String() != "raw" {
		t.Fatalf("raw WriteTo() = %d, %v, %q", n, err, out.String())
	}
}

func TestTCPTunnelWriteToMatchesReadErrorsAndConsumesReadBytes(t *testing.T) {
	for _, tt := range []struct {
		name string
		wire []byte
		want string
	}{
		{"unknown frame", []byte{0x02, 0x00, 0x00, 0x00}, "unexpected TCP tunnel data frame header"},
		{"truncated header", []byte{0x01, 0x00, 0x00}, io.ErrUnexpectedEOF.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader(tt.wire))}
			var out bytes.Buffer
			if _, err := conn.WriteTo(&out); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("WriteTo() error = %v, want %q", err, tt.want)
			}
		})
	}

	conn := &tcpTunnelConn{reader: bufio.NewReader(bytes.NewReader([]byte{1, 0, 0, 4, 'a', 'b', 'c', 'd'}))}
	writer := &limitedErrorWriter{remaining: 2, err: errors.New("write failed")}
	n, err := conn.WriteTo(writer)
	if n != 2 || !errors.Is(err, writer.err) || writer.String() != "ab" {
		t.Fatalf("WriteTo() = %d, %v, %q", n, err, writer.String())
	}
	rest, err := io.ReadAll(conn)
	if err != nil || len(rest) != 0 {
		t.Fatalf("Read() after WriteTo() error = %q, %v", rest, err)
	}
}

type limitedErrorWriter struct {
	bytes.Buffer
	remaining int
	err       error
}

func (w *limitedErrorWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, w.err
	}
	n := min(len(p), w.remaining)
	w.remaining -= n
	_, _ = w.Buffer.Write(p[:n])
	if w.remaining == 0 {
		return n, w.err
	}
	return n, nil
}

func BenchmarkMarshalTCPTunnelAuthRequest(b *testing.B) {
	request := authRequest{
		SID: "sid", AppID: "app", URL: "tcp://192.0.2.1:443", DeviceID: "device",
		ConnectionID: "connection", ProcHash: "hash", UserName: "user", Lang: "en-US",
		DestAddr: "192.0.2.1:443", DestIP: "192.0.2.1", Env: chromeTunnelEnv,
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := marshalSignedAuth(request, key); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTunnelFrameWrite(b *testing.B) {
	for _, size := range []int{1400, 32768} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			out := new(recordingConn)
			c := tcpTunnelConn{Conn: out}
			buf := make([]byte, size)
			b.ReportAllocs()
			for b.Loop() {
				out.Reset()
				if _, err := c.Write(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

type benchmarkReader struct{ r *bytes.Reader }

func (r *benchmarkReader) Read(p []byte) (int, error) { return r.r.Read(p) }

type benchmarkSink struct {
	n int64
}

func (s *benchmarkSink) Write(p []byte) (int, error) {
	s.n += int64(len(p))
	return len(p), nil
}

func (s *benchmarkSink) Reset() { s.n = 0 }

type benchmarkConn struct{ benchmarkSink }

func (c *benchmarkConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *benchmarkConn) Close() error                     { return nil }
func (c *benchmarkConn) LocalAddr() net.Addr              { return nil }
func (c *benchmarkConn) RemoteAddr() net.Addr             { return nil }
func (c *benchmarkConn) SetDeadline(time.Time) error      { return nil }
func (c *benchmarkConn) SetReadDeadline(time.Time) error  { return nil }
func (c *benchmarkConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkTunnelFrameCopy(b *testing.B) {
	const size = 32768
	frame := binary.BigEndian.AppendUint16([]byte{0x01, 0x00}, size)
	frame = append(frame, make([]byte, size)...)
	b.Run("ReadFrom", func(b *testing.B) {
		payload := make([]byte, size)
		src := bytes.NewReader(payload)
		r := &benchmarkReader{src}
		out := tcpTunnelConn{Conn: &benchmarkConn{}}
		b.ReportAllocs()
		b.SetBytes(size)
		for b.Loop() {
			src.Reset(payload)
			out.Conn.(*benchmarkConn).Reset()
			if _, err := io.Copy(&out, r); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteTo", func(b *testing.B) {
		src := bytes.NewReader(frame)
		reader := bufio.NewReader(src)
		conn := tcpTunnelConn{reader: reader}
		out := new(benchmarkSink)
		b.ReportAllocs()
		b.SetBytes(size)
		for b.Loop() {
			src.Reset(frame)
			reader.Reset(src)
			conn.remaining = 0
			out.Reset()
			if _, err := io.Copy(out, &conn); err != nil {
				b.Fatal(err)
			}
		}
	})
}
