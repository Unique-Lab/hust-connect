// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package controller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/core"
	"github.com/Unique-Lab/hust-connect/internal/systemproxy"
)

type fakeProxyTransaction struct {
	applyErr, rollbackErr, closeErr error
	ops                             []string
}

func (t *fakeProxyTransaction) Apply(context.Context, netip.AddrPort) error {
	t.ops = append(t.ops, "apply")
	return t.applyErr
}

func (t *fakeProxyTransaction) Rollback() error {
	t.ops = append(t.ops, "rollback")
	return t.rollbackErr
}

func (t *fakeProxyTransaction) Close() error {
	t.ops = append(t.ops, "close")
	return t.closeErr
}

type localTestConnection struct{ net.Dialer }

func (localTestConnection) Done() <-chan struct{} { return nil }
func (localTestConnection) Err() error            { return nil }
func (localTestConnection) Close()                {}

func freeProxyAddresses(t *testing.T) (string, string) {
	t.Helper()
	a, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	return a.Addr().String(), b.Addr().String()
}

func TestSystemProxyApplyFailureKeepsLocalProxyServing(t *testing.T) {
	for _, test := range []struct {
		name        string
		prepareErr  error
		applyErr    error
		rollbackErr error
		stopErr     error
		wantMode    Mode
		wantWarning error
		wantOps     []string
	}{
		{name: "normal", wantMode: ModeSystemProxy, wantOps: []string{"apply", "close"}},
		{name: "unsupported prepare", prepareErr: systemproxy.ErrUnavailable, wantMode: ModeManual, wantWarning: ErrSystemProxyPrepare},
		{name: "partial write restored", applyErr: systemproxy.ErrConflict, wantMode: ModeManual, wantWarning: ErrSystemProxyApply, wantOps: []string{"apply", "rollback", "close"}},
		{name: "restore retried at stop", applyErr: systemproxy.ErrConflict, rollbackErr: systemproxy.ErrConflict, stopErr: systemproxy.ErrConflict, wantMode: ModeManual, wantWarning: ErrSystemProxyRestore, wantOps: []string{"apply", "rollback", "close"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			socksAddr, httpAddr := freeProxyAddresses(t)
			statePath := filepath.Join(t.TempDir(), "auth.json")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			txn := &fakeProxyTransaction{applyErr: test.applyErr, rollbackErr: test.rollbackErr, closeErr: test.stopErr}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "local proxy reached upstream") }))
			defer upstream.Close()
			var c Controller
			if err := c.startMode(ctx, ModeSystemProxy, func(ctx context.Context, ready func(Snapshot)) error {
				return runProxySession(ctx, Options{Mode: ModeSystemProxy, SOCKSAddr: socksAddr, HTTPAddr: httpAddr, StateFile: statePath}, nil, ready,
					func(context.Context) (proxyTransaction, error) { return txn, test.prepareErr },
					func(context.Context, core.Options) (proxyConnection, error) { return &localTestConnection{}, nil })
			}); err != nil {
				t.Fatal(err)
			}
			status := waitForState(t, &c, Connected)
			if status.Mode != ModeSystemProxy || status.EffectiveMode != test.wantMode || !errors.Is(status.ProxyIssue, test.wantWarning) {
				t.Fatalf("unexpected ready state: %+v", status)
			}
			client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: httpAddr})}}
			defer client.CloseIdleConnections()
			resp, err := client.Get(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != "local proxy reached upstream" {
				t.Fatalf("proxy returned %q, %v", body, err)
			}
			if err := c.Stop(ctx); !errors.Is(err, test.stopErr) {
				t.Fatalf("Stop error = %v, want %v", err, test.stopErr)
			}
			if !reflect.DeepEqual(txn.ops, test.wantOps) {
				t.Fatalf("transaction steps %v, want %v", txn.ops, test.wantOps)
			}
		})
	}
}

func TestRequiredSystemProxyFailure(t *testing.T) {
	for _, cause := range []error{ErrSystemProxyPrepare, ErrSystemProxyApply, ErrSystemProxyRestore} {
		t.Run(cause.Error(), func(t *testing.T) {
			socks, httpAddr := freeProxyAddresses(t)
			opts := Options{Mode: ModeSystemProxy, RequireSystemProxy: true, SOCKSAddr: socks, HTTPAddr: httpAddr, StateFile: filepath.Join(t.TempDir(), "session")}
			txn := &fakeProxyTransaction{applyErr: systemproxy.ErrConflict}
			if cause == ErrSystemProxyRestore {
				txn.rollbackErr = systemproxy.ErrConflict
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := runProxySession(ctx, opts, nil, func(Snapshot) { t.Error("published fallback"); cancel() }, func(context.Context) (proxyTransaction, error) {
				if cause == ErrSystemProxyPrepare {
					return nil, systemproxy.ErrUnavailable
				}
				return txn, nil
			}, func(context.Context, core.Options) (proxyConnection, error) {
				if cause == ErrSystemProxyPrepare {
					t.Fatal("started login after prepare failure")
				}
				return &localTestConnection{}, nil
			})
			if !errors.Is(err, cause) {
				t.Fatal(err)
			}
			if cause != ErrSystemProxyPrepare && !reflect.DeepEqual(txn.ops, []string{"apply", "rollback", "close"}) {
				t.Fatal(txn.ops)
			}
			for _, addr := range []string{socks, httpAddr} {
				l, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				l.Close()
			}
		})
	}
}

func TestSystemProxyRecoveryConflictBlocksBeforeLogin(t *testing.T) {
	socksAddr, httpAddr := freeProxyAddresses(t)
	err := runProxySession(t.Context(), Options{Mode: ModeSystemProxy, SOCKSAddr: socksAddr, HTTPAddr: httpAddr}, nil,
		func(Snapshot) { t.Error("failed recovery published ready state") },
		func(context.Context) (proxyTransaction, error) {
			return nil, errors.Join(systemproxy.ErrRecoveryBlocked, systemproxy.ErrConflict)
		},
		func(context.Context, core.Options) (proxyConnection, error) {
			t.Fatal("started login despite stale endpoint")
			return nil, nil
		})
	if !errors.Is(err, ErrSystemProxyPrepare) || !errors.Is(err, systemproxy.ErrRecoveryBlocked) {
		t.Fatalf("startup error = %v", err)
	}
}

type blockingRestore struct {
	fakeProxyTransaction
	started chan struct{}
	release chan struct{}
}

func (b *blockingRestore) Close() error {
	close(b.started)
	<-b.release
	return b.closeErr
}

type observedConnection struct {
	localTestConnection
	ctx context.Context
}

func (c observedConnection) Done() <-chan struct{} { return c.ctx.Done() }
func (c observedConnection) Err() error            { return context.Cause(c.ctx) }

func TestProxyRestoresBeforeListenerShutdown(t *testing.T) {
	for _, passive := range []bool{false, true} {
		t.Run(fmt.Sprintf("passive=%t", passive), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			socks, web := freeProxyAddresses(t)
			txn := &blockingRestore{started: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(txn.release) })
			defer release()
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			defer upstream.Close()
			var c Controller
			var coreCtx context.Context
			var fail context.CancelCauseFunc
			if err := c.startMode(ctx, ModeSystemProxy, func(ctx context.Context, ready func(Snapshot)) error {
				return runProxySession(ctx, Options{Mode: ModeSystemProxy, SOCKSAddr: socks, HTTPAddr: web, StateFile: filepath.Join(t.TempDir(), "session.json")}, nil, ready,
					func(context.Context) (proxyTransaction, error) { return txn, nil },
					func(lifetime context.Context, _ core.Options) (proxyConnection, error) {
						coreCtx, fail = context.WithCancelCause(lifetime)
						return &observedConnection{ctx: coreCtx}, nil
					})
			}); err != nil {
				t.Fatal(err)
			}
			waitForState(t, &c, Connected)
			client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: web})}}
			defer client.CloseIdleConnections()
			request := func(reuse bool) {
				req, _ := http.NewRequestWithContext(ctx, "GET", upstream.URL, nil)
				req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
					if info.Reused != reuse {
						t.Errorf("connection reuse = %t, want %t", info.Reused, reuse)
					}
				}}))
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Fatalf("status %d", resp.StatusCode)
				}
			}
			request(false)
			lost := errors.New("uplink lost")
			if passive {
				fail(lost)
			} else {
				go func() { _ = c.Stop(ctx) }()
			}
			select {
			case <-txn.started:
			case <-ctx.Done():
				t.Fatal("restore never started")
			}
			if !passive {
				if coreCtx.Err() != nil {
					t.Fatal("core stopped before restore")
				}
				request(true)
				client.CloseIdleConnections()
				request(false)
			}
			release()
			state := waitForState(t, &c, Disconnected)
			if passive != errors.Is(state.Err, lost) || state.CleanupErr != nil || coreCtx.Err() == nil {
				t.Fatalf("after shutdown %+v, core %v", state, coreCtx.Err())
			}
			if conn, err := net.DialTimeout("tcp", web, time.Second); err == nil {
				conn.Close()
				t.Fatal("still listening after shutdown")
			}
		})
	}
}

type desktopLoginStub struct {
	authchallenge.HandlerFunc
	usesProxy bool
}

func (h desktopLoginStub) UsesSystemProxy() bool { return h.usesProxy }

func TestDesktopProxyPreflightOnEveryAttempt(t *testing.T) {
	for _, mode := range []Mode{ModeManual, ModeTUN} {
		for _, usesProxy := range []bool{true, false} {
			h := desktopLoginStub{usesProxy: usesProxy}
			opts := Options{Mode: mode, ChallengeHandler: h}
			for _, failure := range []error{nil, systemproxy.ErrUnavailable, systemproxy.ErrConflict, nil} {
				called := false
				warning, blocked := checkDesktopProxy(t.Context(), opts, func(context.Context) error { called = true; return failure })
				if !called || (blocked != nil) != (failure != nil && usesProxy) || (warning != nil) != (failure != nil && !usesProxy) {
					t.Fatalf("%s usesProxy=%t: warning=%v blocked=%v", mode, usesProxy, warning, blocked)
				}
			}
		}
	}
}

func (*fakeProxyTransaction) Check(context.Context) error { return nil }
func (localTestConnection) Health() core.HealthSnapshot   { return core.HealthSnapshot{} }

type failedProxyConnection struct {
	localTestConnection
	failure error
	closes  int
}

func (c *failedProxyConnection) Err() error { return c.failure }
func (c *failedProxyConnection) Close()     { c.closes++ }

func TestFailedActivationPreservesCleanup(t *testing.T) {
	socks, httpAddr := freeProxyAddresses(t)
	conn := &failedProxyConnection{failure: errors.New("transport failed")}
	txn := &fakeProxyTransaction{closeErr: errors.New("restore failed")}
	err := runProxySession(t.Context(), Options{Mode: ModeSystemProxy, SOCKSAddr: socks, HTTPAddr: httpAddr, StateFile: filepath.Join(t.TempDir(), "state")}, nil,
		func(Snapshot) { t.Fatal("published a failed connection") },
		func(context.Context) (proxyTransaction, error) { return txn, nil },
		func(context.Context, core.Options) (proxyConnection, error) { return conn, nil })
	for _, want := range []error{conn.failure, txn.closeErr, ErrSystemProxyRestore} {
		if !errors.Is(err, want) {
			t.Errorf("missing %v in %v", want, err)
		}
	}
	if conn.closes != 1 || !reflect.DeepEqual(txn.ops, []string{"close"}) {
		t.Fatalf("close=%d proxy=%v", conn.closes, txn.ops)
	}
	for _, addr := range []string{socks, httpAddr} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
}

func TestCancelAtProxyStage(t *testing.T) {
	for _, stage := range []string{"listen", "gateway", "system-proxy"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			txn := &fakeProxyTransaction{}
			socks, web := freeProxyAddresses(t)
			opts := Options{Mode: ModeSystemProxy, SOCKSAddr: socks, HTTPAddr: web, StateFile: filepath.Join(t.TempDir(), "state")}
			opts.progress = &progress{notify: func(d Diagnostics) {
				if d.Stage == stage {
					cancel()
				}
			}}
			err := runProxySession(ctx, opts, nil, func(Snapshot) { t.Error("published ready after cancellation") },
				func(context.Context) (proxyTransaction, error) { return txn, nil },
				func(context.Context, core.Options) (proxyConnection, error) {
					if stage != "system-proxy" {
						t.Error("started login after cancellation")
					}
					return &localTestConnection{}, nil
				})
			if !errors.Is(err, context.Canceled) || !reflect.DeepEqual(txn.ops, []string{"close"}) {
				t.Fatalf("cancel at %s: err=%v ops=%v", stage, err, txn.ops)
			}
			for _, addr := range []string{socks, web} {
				l, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				l.Close()
			}
		})
	}
}

func TestStopRetainsProxyCleanup(t *testing.T) {
	var c Controller
	restore := errors.New("restore failed")
	primary := errors.New("connection failed")
	conn := &failedProxyConnection{failure: primary}
	txn := &fakeProxyTransaction{closeErr: restore}
	socks, web := freeProxyAddresses(t)
	opts := Options{Mode: ModeSystemProxy, SOCKSAddr: socks, HTTPAddr: web, StateFile: filepath.Join(t.TempDir(), "state")}
	if err := c.startMode(t.Context(), ModeSystemProxy, func(ctx context.Context, publish func(Snapshot)) error {
		return runProxySession(ctx, opts, nil, publish, func(context.Context) (proxyTransaction, error) { return txn, nil }, func(context.Context, core.Options) (proxyConnection, error) { return conn, nil })
	}); err != nil {
		t.Fatal(err)
	}
	state := waitForState(t, &c, Disconnected)
	for _, err := range []error{state.CleanupErr, c.Stop(t.Context())} {
		if !errors.Is(err, restore) || errors.Is(err, primary) {
			t.Errorf("wrong cleanup errors: %v", err)
		}
	}
}
