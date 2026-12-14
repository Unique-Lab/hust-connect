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
	"testing/synctest"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/atrust/auth"
)

func TestSessionRefreshPublishesAndPersists(t *testing.T) {
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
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
	}, auth.ClientAuthData{DeviceID: "device", ServerVersionInfo: json.RawMessage(`{"code":0}`)}, func(data []byte, resumed bool) error {
		if !resumed {
			t.Error("refresh cannot supersede another login")
		}
		if sid, err := c.snapshot().sessionSID(); sid.sid != "new" || err != nil {
			t.Errorf("published SID = %v, %v", sid, err)
		}
		persisted <- data
		return nil
	}, time.Millisecond)
	select {
	case <-retried:
		if n, failed := c.RefreshStatus(); n != 1 || failed {
			t.Fatalf("refresh = %d failed=%v", n, failed)
		}
	case <-time.After(time.Second):
		t.Fatal("next refresh did not start")
	}
	if c.SessionRefresh().LastSuccess.IsZero() {
		t.Fatal("successful refresh missing timestamp")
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
	if sid, err := c.snapshot().sessionSID(); sid.sid != "new" || err != nil {
		t.Fatalf("retained SID = %v, %v", sid, err)
	}
}

func TestSessionRefreshPreservesSIDOnTransientFailureAndCancels(t *testing.T) {
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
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
		if n, failed := c.RefreshStatus(); n != 0 || !failed {
			t.Fatalf("refresh = %d failed=%v", n, failed)
		}
	case <-time.After(time.Second):
		t.Fatal("no retry")
	}
	if sid, err := c.snapshot().sessionSID(); sid.sid != "old" || err != nil {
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
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
	defer c.Close()
	info := clientInfo{sidProvider: func() (sessionTicket, error) { return c.snapshot().sessionSID() }}
	meta := packetMeta{proto: 17, srcIP: [4]byte{192, 0, 2, 1}, dstIP: [4]byte{198, 51, 100, 2}, srcPort: 1234, dstPort: 53}
	for _, sid := range []string{"first", "second"} {
		c.setSessionSID(sid, nil)
		data, err := buildAuthRequest(info, []byte("key"), &conntrack{key: meta, appID: "app", authID: 1})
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
		if signature != auth.Signature([]byte("key"), unsigned) {
			t.Fatal("signature did not cover current SID")
		}
	}
	c.setSessionSID("", auth.ErrSessionInvalid)
	if _, err := buildAuthRequest(info, []byte("key"), &conntrack{key: meta}); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("auth error = %v", err)
	}
}

func TestConcurrentSessionSIDReaders(t *testing.T) {
	c := NewControl(ControlOptions{})
	defer c.Close()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.snapshot().sessionSID()
			}
		}()
	}
	for i := 0; i < 1000; i++ {
		c.setSessionSID("new", nil)
	}
	wg.Wait()
}

func TestSessionInvalidCancelsClient(t *testing.T) {
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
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
			if err := parseTunnelAuthResponse("IP", []byte(payload)); !errors.Is(err, auth.ErrSessionInvalid) {
				t.Errorf("IP tunnel error = %v, want session invalid", err)
			}
			if err := parseTunnelAuthResponse("TCP", []byte(payload)); !errors.Is(err, auth.ErrSessionInvalid) {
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
	c := NewControl(ControlOptions{})
	c.setSessionSID("old", nil)
	defer c.Close()
	old, _ := c.snapshot().sessionSID()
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
	if ticket, err := c.snapshot().sessionSID(); ticket.sid != "new" || err != nil || c.Context().Err() != nil {
		t.Fatal("late rejection invalidated refreshed session")
	}
	current, _ := c.snapshot().sessionSID()
	c.invalidateSession(current.generation, auth.ErrSessionInvalid)
	if !errors.Is(context.Cause(c.Context()), auth.ErrSessionInvalid) {
		t.Fatal("current generation rejection did not terminate session")
	}
}

func TestConcurrentVIPUpdatesCommitTogether(t *testing.T) {
	conn := &l3TunnelConn{addr: "node.example:443", closeCh: make(chan struct{})}
	tunnel := &DataPlane{
		setup:  TransportSetup{ctx: t.Context(), snapshot: func() gatewaySnapshot { return gatewaySnapshot{} }},
		groups: map[string]*l3Group{"group": {conn: conn}},
	}
	first, second := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
	entered, release := make(chan struct{}), make(chan struct{})
	var applied net.IP
	secondEntered := make(chan struct{})
	tunnel.applyVIP = func(ip net.IP) error {
		applied = ip
		if ip.Equal(first) {
			close(entered)
			<-release
		} else {
			close(secondEntered)
		}
		return nil
	}
	var wg sync.WaitGroup
	wg.Go(func() { tunnel.updateConnVIP("group", conn, []net.IP{first}) })
	<-entered
	wg.Go(func() { tunnel.updateConnVIP("group", conn, []net.IP{second}) })
	select {
	case <-secondEntered:
		t.Error("second VIP reached the stack before first VIP was committed")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	got, err := tunnel.IP()
	if err != nil || !got.Equal(second) || !applied.Equal(second) {
		t.Fatalf("VIP mismatch: client=%v stack=%v err=%v", got, applied, err)
	}
}

func TestPublishedNodeSnapshotReplacesRoutesWithoutMutatingReaders(t *testing.T) {
	control := NewControl(ControlOptions{Context: t.Context()})
	defer control.Close()
	control.setSessionSID("first", nil)
	selected := map[string]string{"group": "old.example:443"}
	control.publishNodes(nodeSnapshot{major: "group", addresses: selected})
	old := control.snapshot()
	selected["group"] = "modified.by.caller:443"
	control.setSessionSID("second", nil)
	control.publishNodes(nodeSnapshot{major: "group", addresses: map[string]string{"group": "new.example:443"}})
	next := control.snapshot()
	if old.nodes.nodeForGroup("missing") != "old.example:443" || next.nodes.nodeForGroup("missing") != "new.example:443" {
		t.Fatal("publishing a node revision changed a previous reader")
	}
	if old.ticket.sid != "first" || next.ticket.sid != "second" || next.ticket.generation != old.ticket.generation+1 {
		t.Fatal("publishing gateways changed ticket generation")
	}
}

func TestTransportPublicationKeepsSnapshotReadersFree(t *testing.T) {
	control := NewControl(ControlOptions{Context: t.Context()})
	defer control.Close()
	control.setSessionSID("initial", nil)
	if !control.withSnapshot(func(snapshot gatewaySnapshot) bool {
		if control.publicationMu.TryLock() {
			control.publicationMu.Unlock()
			t.Fatal("gateway mutations were not excluded during publication")
		}
		return control.snapshot().ticket == snapshot.ticket
	}) {
		t.Fatal("callback could not read its current gateway ticket")
	}
}

func TestDataPlanePreparesNewNodeWithoutInterruptingIncumbent(t *testing.T) {
	control := NewControl(ControlOptions{Context: t.Context()})
	defer control.Close()
	control.setSessionSID("sid", nil)
	control.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "old.example:443"}})
	data := NewDataPlane(&TransportSetup{
		ctx: control.Context(), snapshot: control.snapshot, withSnapshot: control.withSnapshot, nodesChanged: control.nodesChanged,
	})
	defer data.Close()

	old := &l3TunnelConn{
		addr: "old.example:443", closeCh: make(chan struct{}),
		tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{}),
	}
	started, stopped := make(chan struct{}), make(chan struct{})
	data.connsMu.Lock()
	data.connect = func(ctx context.Context, addr string, _ *conntrackMgr) (*l3TunnelConn, error) {
		if addr != "new.example:443" {
			t.Error("data plane attempted a stale node")
		}
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	}
	data.groups = map[string]*l3Group{"group": {conn: old}}
	data.connsMu.Unlock()

	control.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "new.example:443"}})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("data plane did not prepare the candidate")
	}
	if conn, err := data.getConn("group"); err != nil || conn != old || !data.activeConn("group", old) {
		t.Fatal("preparing the candidate interrupted the incumbent")
	}
	data.Close()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("closing data plane did not cancel the in-flight dial")
	}
	select {
	case <-old.closeCh:
	default:
		t.Fatal("closing data plane did not close the incumbent")
	}
	if control.Context().Err() != nil {
		t.Fatal("closing data plane ended the control session")
	}
}

func TestL3HandshakeRejectionUsesCurrentNodeAndTicket(t *testing.T) {
	for _, stale := range []string{"", "node", "ticket"} {
		name := stale
		if name == "" {
			name = "current"
		}
		t.Run(name, func(t *testing.T) {
			control := NewControl(ControlOptions{Context: t.Context()})
			defer control.Close()
			control.setSessionSID("initial", nil)
			control.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "old.example:443"}})
			data := NewDataPlane(&TransportSetup{
				ctx: control.Context(), snapshot: control.snapshot, rejectHandshake: control.invalidateTunnelSession,
			})
			defer data.Close()
			data.reconnectInterval = time.Millisecond
			started := make(chan struct{})
			changed := make(chan struct{})
			retried := make(chan struct{})
			calls := 0
			data.connect = func(ctx context.Context, _ string, _ *conntrackMgr) (*l3TunnelConn, error) {
				calls++
				if calls > 1 {
					close(retried)
					<-ctx.Done()
					return nil, ctx.Err()
				}
				generation := control.snapshot().ticket.generation
				close(started)
				select {
				case <-changed:
					return nil, &l3HandshakeRejection{auth.ErrSessionInvalid, generation}
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			data.connsMu.Lock()
			data.startConnectLocked("group", data.groupLocked("group"), true)
			data.connsMu.Unlock()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("L3 handshake did not start")
			}
			switch stale {
			case "node":
				control.publishNodes(nodeSnapshot{addresses: map[string]string{"group": "new.example:443"}})
			case "ticket":
				control.setSessionSID("refreshed", nil)
			}
			close(changed)
			if stale == "" {
				select {
				case <-data.setup.ctx.Done():
					if !errors.Is(context.Cause(control.Context()), auth.ErrSessionInvalid) {
						t.Fatal("current rejection did not invalidate the session")
					}
				case <-time.After(time.Second):
					t.Fatal("session invalidation did not close the data plane")
				}
				return
			}
			select {
			case <-retried:
				if err := control.Context().Err(); err != nil {
					t.Fatalf("stale rejection invalidated the session: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("L3 tunnel did not retry after stale rejection")
			}
		})
	}
}

func (c *Control) setSessionSID(sid string, err error) {
	c.publicationMu.Lock()
	defer c.publicationMu.Unlock()
	next := c.snapshot()
	next.ticket = sessionTicket{sid, next.ticket.generation + 1}
	next.sessionErr = err
	c.current.Store(&next)
}

// Exercise overlapping timers without shortening production intervals.
func TestMaintenanceAcrossRefreshCycles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewControl(ControlOptions{})
		defer c.Close()
		c.setSessionSID("initial", nil)
		start := time.Now()
		c.startNodeRefresh(nodeCatalog{}, nil, 5*time.Minute)
		attempts := 0
		c.startSessionRefresh(func(context.Context) (auth.LoginResult, error) {
			attempts++
			switch attempts {
			case 1:
				return auth.LoginResult{}, errors.New("temporary failure")
			case 2:
				return auth.LoginResult{SID: "renewed"}, nil
			default:
				return auth.LoginResult{SID: "latest"}, nil
			}
		}, auth.ClientAuthData{}, nil, 30*time.Minute)
		synctest.Wait()
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		if n, failed := c.RefreshStatus(); n != 0 || !failed || c.Context().Err() != nil || !c.SessionRefresh().LastSuccess.IsZero() || c.snapshot().ticket.sid != "initial" {
			t.Fatal("transient error changed active ticket or availability")
		}
		time.Sleep(35 * time.Minute)
		synctest.Wait()
		if n, failed := c.RefreshStatus(); n != 2 || failed || c.snapshot().ticket.sid != "latest" || c.Context().Err() != nil {
			t.Fatal("refresh did not recover")
		}
		if c.SessionRefresh().LastSuccess.Sub(start) != 61*time.Minute || c.LastNodeRefresh().Sub(start) != 65*time.Minute {
			t.Fatal("incorrect refresh timestamps")
		}
	})
}

func TestRefreshSnapshotAfterFailure(t *testing.T) {
	c := NewControl(ControlOptions{})
	defer c.Close()
	c.recordRefresh(true)
	first := c.SessionRefresh()
	c.recordRefresh(false)
	next := c.SessionRefresh()
	if !next.Failed || first.Failed || next.Count != 1 || first.LastSuccess.IsZero() || next.LastSuccess != first.LastSuccess {
		t.Fatalf("first=%+v next=%+v", first, next)
	}
}
