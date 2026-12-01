// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package atrust

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
)

func TestSessionRefreshPublishesAndPersists(t *testing.T) {
	c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
	defer c.Close()
	persisted := make(chan []byte, 1)
	retried := make(chan struct{})
	calls := 0
	c.startSessionRefresh(func(ctx context.Context) (auth.LoginResult, error) {
		calls++
		if calls == 1 {
			return auth.LoginResult{SID: "new", Cookies: []auth.Cookie{{Name: "sid", Value: "new"}}}, nil
		}
		close(retried)
		<-ctx.Done()
		return auth.LoginResult{}, ctx.Err()
	}, auth.ClientAuthData{DeviceID: "device", ServerVersionInfo: json.RawMessage(`{"code":0}`)}, func(data []byte) error {
		if sid, err := c.sessionSID(); sid.sid != "new" || err != nil {
			t.Errorf("published SID = %v, %v", sid, err)
		}
		persisted <- data
		return nil
	}, time.Millisecond)
	select {
	case <-retried:
	case <-c.refreshDone:
		t.Fatal("refresh stopped unexpectedly")
	case <-time.After(time.Second):
		t.Fatal("next refresh did not start")
	}
	if calls != 2 {
		t.Fatalf("refresh calls = %d", calls)
	}
	var saved auth.ClientAuthData
	select {
	case data := <-persisted:
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cookies not persisted")
	}
	if saved.DeviceID != "device" || len(saved.ServerVersionInfo) == 0 || saved.Cookies[0].Value != "new" {
		t.Fatalf("saved = %+v", saved)
	}
	if sid, err := c.sessionSID(); sid.sid != "new" || err != nil {
		t.Fatalf("retained SID = %v, %v", sid, err)
	}
	if sid, err := (clientInfo{sidProvider: c.sessionSID}).currentSID(); sid.sid != "new" || err != nil {
		t.Fatalf("L3 SID = %v, %v", sid, err)
	}
}

func TestSessionRefreshPreservesSIDOnTransientFailureAndCancels(t *testing.T) {
	c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
	defer c.Close()
	second := make(chan struct{})
	calls := 0
	c.startSessionRefresh(func(ctx context.Context) (auth.LoginResult, error) {
		calls++
		if calls == 1 {
			return auth.LoginResult{}, errors.New("temporary network error")
		}
		close(second)
		<-ctx.Done()
		return auth.LoginResult{}, ctx.Err()
	}, auth.ClientAuthData{}, nil, time.Millisecond)
	select {
	case <-second:
	case <-time.After(time.Second):
		t.Fatal("no retry")
	}
	if sid, err := c.sessionSID(); sid.sid != "old" || err != nil {
		t.Fatalf("SID = %v, %v", sid, err)
	}
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel refresh")
	}
}

func TestExistingL3InfoUsesCurrentSIDAndSignsIt(t *testing.T) {
	c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
	defer c.Close()
	info := clientInfo{sid: "old", sidProvider: c.sessionSID}
	meta := packetMeta{atype: 4, proto: 17, srcIP: net.IPv4(192, 0, 2, 1), dstIP: net.IPv4(198, 51, 100, 2), srcPort: 1234, dstPort: 53}
	for _, sid := range []string{"first", "second"} {
		c.setSessionSID(sid, nil)
		data, err := buildAuthRequest(info, []byte("key"), meta, &conntrack{appID: "app", authID: 1})
		if err != nil {
			t.Fatal(err)
		}
		var req authRequestIP
		if err := json.Unmarshal(data, &req); err != nil {
			t.Fatal(err)
		}
		if req.Sid != sid {
			t.Fatalf("wire SID = %q, want %q", req.Sid, sid)
		}
		signature := req.XRequestSig
		req.XRequestSig = ""
		unsigned, _ := json.Marshal(req)
		if signature != calcXRequestSig([]byte("key"), unsigned) {
			t.Fatal("signature did not cover current SID")
		}
	}
	c.setSessionSID("", auth.ErrSessionInvalid)
	if _, err := buildAuthRequest(info, []byte("key"), meta, &conntrack{}); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("auth error = %v", err)
	}
}

func TestConcurrentSessionSIDReaders(t *testing.T) {
	c := NewClient(ClientOptions{})
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.sessionSID()
			}
		}()
	}
	for i := 0; i < 1000; i++ {
		c.setSessionSID("new", nil)
	}
	wg.Wait()
}

func TestSessionInvalidCancelsClient(t *testing.T) {
	c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
	defer c.Close()

	c.startSessionRefresh(func(context.Context) (auth.LoginResult, error) {
		return auth.LoginResult{}, fmt.Errorf("refresh rejected: %w", auth.ErrSessionInvalid)
	}, auth.ClientAuthData{}, nil, time.Millisecond)
	select {
	case <-c.Context().Done():
		if err := context.Cause(c.Context()); !errors.Is(err, auth.ErrSessionInvalid) {
			t.Fatalf("context cause = %v, want session invalid", err)
		}
	case <-time.After(time.Second):
		t.Fatal("session rejection did not cancel the client")
	}
}

func TestTunnelAuthenticationReportsInvalidSession(t *testing.T) {
	for _, code := range []int{10000004, 75500002} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			payload := fmt.Sprintf(`{"code":%d,"message":"session rejected"}`, code)
			if err := parseIPAuthResponse([]byte(payload)); !errors.Is(err, auth.ErrSessionInvalid) {
				t.Errorf("IP tunnel error = %v, want session invalid", err)
			}
			if err := parseTCPTunnelAuthResponse(payload); !errors.Is(err, auth.ErrSessionInvalid) {
				t.Errorf("TCP tunnel error = %v, want session invalid", err)
			}

			var got error
			conn := &l3TunnelConn{tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}), closeCh: make(chan struct{}), info: clientInfo{onSessionInvalid: func(_ uint64, err error) { got = err }}}
			conn.handleAuthResp(authImmediateRetryStatus, []byte(payload))
			if !errors.Is(got, auth.ErrSessionInvalid) {
				t.Errorf("L3 resource error = %v, want session invalid", got)
			}
		})
	}
}

func TestLateSessionRejectionAfterRefresh(t *testing.T) {
	c := NewClient(ClientOptions{Session: SessionOptions{SID: "old"}})
	defer c.Close()
	old, _ := c.sessionSID()
	c.setSessionSID("new", nil)
	// The gateway can reject an L3 resource request without echoing its ID.
	conn := &l3TunnelConn{
		info:              clientInfo{onSessionInvalid: c.invalidateSession},
		sessionGeneration: old.generation,
		tlsConn:           tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
		closeCh:           make(chan struct{}),
	}
	conn.handleAuthResp(1, []byte(`{"code":75500002}`))
	select {
	case <-conn.closeCh:
	default:
		t.Fatal("rejected L3 connection remained open")
	}
	if ticket, err := c.sessionSID(); ticket.sid != "new" || err != nil || c.Context().Err() != nil {
		t.Fatal("late rejection invalidated refreshed session")
	}
	current, _ := c.sessionSID()
	c.invalidateSession(current.generation, auth.ErrSessionInvalid)
	if !errors.Is(context.Cause(c.Context()), auth.ErrSessionInvalid) {
		t.Fatal("current generation rejection did not terminate session")
	}
}

func TestConcurrentVIPUpdatesCommitTogether(t *testing.T) {
	c := NewClient(ClientOptions{})
	defer c.Close()
	tunnel := &L3Tunnel{client: c}
	first, second := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	entered, release := make(chan struct{}), make(chan struct{})
	var applied net.IP
	secondEntered := make(chan struct{})
	c.SetIPUpdateHandler(func(ip net.IP) error {
		applied = ip
		if ip.Equal(first) {
			close(entered)
			<-release
		} else {
			close(secondEntered)
		}
		return nil
	})
	var wg sync.WaitGroup
	wg.Go(func() { tunnel.updateVIP([]net.IP{first}) })
	<-entered
	wg.Go(func() { tunnel.updateVIP([]net.IP{second}) })
	select {
	case <-secondEntered:
		t.Error("second VIP reached the stack before first VIP was committed")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	got, err := c.IP()
	if err != nil || !got.Equal(second) || !tunnel.ip.Equal(second) || !applied.Equal(second) || !tunnel.vipList[0].Equal(second) {
		t.Fatalf("VIP mismatch: client=%v tunnel=%v list=%v stack=%v err=%v", got, tunnel.ip, tunnel.vipList, applied, err)
	}
}
