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
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core"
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
func (localTestConnection) Close() error          { return nil }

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
		{name: "unsupported prepare", prepareErr: ErrSystemProxyUnavailable, wantMode: ModeManual, wantWarning: ErrSystemProxyPrepare},
		{name: "partial write restored", applyErr: ErrSystemProxyConflict, wantMode: ModeManual, wantWarning: ErrSystemProxyApply, wantOps: []string{"apply", "rollback", "close"}},
		{name: "restore retried at stop", applyErr: ErrSystemProxyConflict, rollbackErr: ErrSystemProxyConflict, stopErr: ErrSystemProxyConflict, wantMode: ModeManual, wantWarning: ErrSystemProxyRestore, wantOps: []string{"apply", "rollback", "close"}},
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
			if err := c.startMode(ctx, ModeSystemProxy, func(ctx context.Context, ready func(SessionStatus)) error {
				return runProxySession(ctx, Options{Mode: ModeSystemProxy, SOCKSAddr: socksAddr, HTTPAddr: httpAddr, StateFile: statePath}, ready,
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

func TestSystemProxyRecoveryConflictBlocksBeforeLogin(t *testing.T) {
	socksAddr, httpAddr := freeProxyAddresses(t)
	err := runProxySession(t.Context(), Options{Mode: ModeSystemProxy, SOCKSAddr: socksAddr, HTTPAddr: httpAddr},
		func(SessionStatus) { t.Error("failed recovery published ready state") },
		func(context.Context) (proxyTransaction, error) {
			return nil, errors.Join(ErrProxyRecoveryBlocked, ErrSystemProxyConflict)
		},
		func(context.Context, core.Options) (proxyConnection, error) {
			t.Fatal("started login despite stale endpoint")
			return nil, nil
		})
	if !errors.Is(err, ErrSystemProxyPrepare) || !errors.Is(err, ErrProxyRecoveryBlocked) {
		t.Fatalf("startup error = %v", err)
	}
}
