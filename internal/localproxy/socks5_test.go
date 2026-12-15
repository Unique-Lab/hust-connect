// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package localproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

const (
	socksGreeting = "\x05\x01\x00"
	socksNoAuth   = "\x05\x00"
	socksIPv4     = "\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb"
	socksSuccess  = "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
)

// Read one byte at a time so every protocol field can span multiple reads.
type fragmentedSOCKSConn struct {
	net.Conn
	input     io.Reader
	output    bytes.Buffer
	failWrite int
}

func (c *fragmentedSOCKSConn) Read(p []byte) (int, error) { return c.input.Read(p) }

func (c *fragmentedSOCKSConn) Write(p []byte) (int, error) {
	if c.failWrite > 0 {
		c.failWrite--
		if c.failWrite == 0 {
			return 0, io.ErrClosedPipe
		}
	}
	return c.output.Write(p)
}

func TestSOCKS5Protocol(t *testing.T) {
	failure := socksNoAuth + "\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"
	unsupported := socksNoAuth + "\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"
	badAddress := socksNoAuth + "\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00"
	longName := strings.Repeat("a", 255)
	for _, tc := range []struct {
		name, input, reply, target string
	}{
		{"wrong greeting version", "\x04\x01\x00", "", ""},
		{"short greeting", "\x05", "", ""},
		{"short methods", "\x05\x02\x00", "", ""},
		{"no methods", "\x05\x00", "\x05\xff", ""},
		{"no acceptable method", "\x05\x01\x02", "\x05\xff", ""},
		{"wrong request version", socksGreeting + "\x04\x01\x00\x01", socksNoAuth, ""},
		{"short request", socksGreeting + "\x05\x01", socksNoAuth, ""},
		{"bind", socksGreeting + "\x05\x02\x00\x01", unsupported, ""},
		{"UDP associate", socksGreeting + "\x05\x03\x00\x01", unsupported, ""},
		{"reserved byte", socksGreeting + "\x05\x01\x01\x01", failure, ""},
		{"unknown address type", socksGreeting + "\x05\x01\x00\x02", badAddress, ""},
		{"short IPv4", socksGreeting + socksIPv4[:7], badAddress, ""},
		{"short IPv6", socksGreeting + "\x05\x01\x00\x04\x20\x01", badAddress, ""},
		{"missing length", socksGreeting + "\x05\x01\x00\x03", badAddress, ""},
		{"empty name", socksGreeting + "\x05\x01\x00\x03\x00", badAddress, ""},
		{"short name", socksGreeting + "\x05\x01\x00\x03\x04abc", badAddress, ""},
		{"short port", socksGreeting + socksIPv4[:9], socksNoAuth, ""},
		{"multiple methods and IPv4", "\x05\x02\x02\x00" + socksIPv4, failure, "192.0.2.1:443"},
		{"IPv6", socksGreeting + "\x05\x01\x00\x04" + string(net.ParseIP("2001:db8::1")) + "\x01\xbb", failure, "[2001:db8::1]:443"},
		{"domain", socksGreeting + "\x05\x01\x00\x03\x0bcampus.test\x00\x50", failure, "campus.test:80"},
		{"maximum length", socksGreeting + "\x05\x01\x00\x03\xff" + longName + "\xff\xff", failure, longName + ":65535"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &fragmentedSOCKSConn{input: iotest.OneByteReader(strings.NewReader(tc.input))}
			calls := 0
			serveSOCKSConn(t.Context(), client, func(_ context.Context, network, target string) (net.Conn, error) {
				calls++
				if network != "tcp" || target != tc.target {
					t.Errorf("dial(%q, %q), want tcp %q", network, target, tc.target)
				}
				return nil, errors.New("test dial failure")
			})
			if calls > 1 || (calls == 0) != (tc.target == "") {
				t.Errorf("got %d dials for expected target %q", calls, tc.target)
			}
			if got := client.output.String(); got != tc.reply {
				t.Errorf("reply % x, want % x", got, tc.reply)
			}
		})
	}
}

func TestSOCKS5ReplyFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write int
	}{
		{"greeting", 1},
		{"connect", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &fragmentedSOCKSConn{
				input:     strings.NewReader(socksGreeting + socksIPv4),
				failWrite: tc.write,
			}
			upstream, peer := net.Pipe()
			defer upstream.Close()
			defer peer.Close()
			if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			dialed := false
			serveSOCKSConn(t.Context(), client, func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return upstream, nil
			})
			if dialed != (tc.write == 2) {
				t.Fatalf("unexpected dial state %v", dialed)
			}
			if dialed {
				expectSOCKSEOF(t, peer)
			}
		})
	}
}

func startSOCKS5(t *testing.T, dial DialContext) (*net.TCPConn, context.CancelFunc) {
	t.Helper()
	listeners, err := Listen("127.0.0.1:0", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- listeners.Serve(ctx, dial) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	client, err := net.DialTimeout("tcp", listeners.socks.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return client.(*net.TCPConn), cancel
}

func expectSOCKSBytes(t *testing.T, c net.Conn, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("read % x, %v, want % x", got, err, want)
	}
}

func expectSOCKSEOF(t *testing.T, c net.Conn) {
	t.Helper()
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("read %d bytes, %v, want EOF", n, err)
	}
}

func TestSOCKS5CancelHandshake(t *testing.T) {
	client, cancel := startSOCKS5(t, func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected dial before CONNECT")
		return nil, errors.New("unexpected dial")
	})
	if _, err := io.WriteString(client, socksGreeting); err != nil {
		t.Fatal(err)
	}
	expectSOCKSBytes(t, client, socksNoAuth)
	cancel()
	expectSOCKSEOF(t, client)
}

func TestSOCKS5UpstreamWithoutHalfClose(t *testing.T) {
	upstream, peer := net.Pipe()
	defer upstream.Close()
	defer peer.Close()
	client, _ := startSOCKS5(t, func(context.Context, string, string) (net.Conn, error) {
		return upstream, nil
	})
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(client, socksGreeting+socksIPv4); err != nil {
		t.Fatal(err)
	}
	expectSOCKSBytes(t, client, socksNoAuth+socksSuccess)
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	expectSOCKSEOF(t, peer)
	expectSOCKSEOF(t, client)
}

func TestSOCKS5Relay(t *testing.T) {
	for _, mode := range []string{"client half-close", "upstream half-close", "cancel", "upstream reset"} {
		t.Run(mode, func(t *testing.T) {
			origin, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			client, cancel := startSOCKS5(t, func(ctx context.Context, network, target string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, origin.Addr().String())
			})
			if _, err := io.WriteString(client, socksGreeting+socksIPv4+"payload"); err != nil {
				t.Fatal(err)
			}
			expectSOCKSBytes(t, client, socksNoAuth+socksSuccess)
			if err := origin.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			peer, err := origin.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			expectSOCKSBytes(t, peer, "payload")
			switch mode {
			case "cancel":
				cancel()
				expectSOCKSEOF(t, client)
				expectSOCKSEOF(t, peer)
				return
			case "upstream reset":
				if err := peer.SetLinger(0); err != nil {
					t.Fatal(err)
				}
				peer.Close()
				expectSOCKSEOF(t, client)
				return
			case "upstream half-close":
				client, peer = peer, client
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			expectSOCKSEOF(t, peer)
			if _, err := io.WriteString(peer, "reply after EOF"); err != nil {
				t.Fatal(err)
			}
			expectSOCKSBytes(t, client, "reply after EOF")
		})
	}
}
