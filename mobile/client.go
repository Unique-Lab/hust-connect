// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package mobile exposes the Go core to Android through gomobile.
package mobile

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/atrust"
	"github.com/Unique-Lab/hust-connect/internal/controller"
	"github.com/Unique-Lab/hust-connect/internal/log"
)

// FormatLog formats a local Android event without enabling private core logs.
func FormatLog(event string, warning bool) string {
	level := log.Info
	if warning {
		level = log.Warn
	}
	return log.Line(level, "android", event)
}

// Client owns one Go connection and its Android-private session file.
type Client struct {
	statePath string
	session   controller.Controller
	lifecycle sync.Mutex
	loginMu   sync.Mutex
	attemptID int64
	nextLogin int64
	pending   *loginAttempt
}

// ClientSnapshot is one immutable view of an accepted VPN attempt. The attempt
// ID stays the same through cleanup and changes only when a new start is accepted.
type ClientSnapshot struct {
	stage, failedAt, reason string
	onlineMillis            int64
	attemptID               int64
	status                  string
	errorCode               string
	login                   *LoginRequest
}

func (s *ClientSnapshot) Stage() string               { return s.stage }
func (s *ClientSnapshot) FailedAt() string            { return s.failedAt }
func (s *ClientSnapshot) Reason() string              { return s.reason }
func (s *ClientSnapshot) OnlineMillis() int64         { return s.onlineMillis }
func (s *ClientSnapshot) AttemptID() int64            { return s.attemptID }
func (s *ClientSnapshot) Status() string              { return s.status }
func (s *ClientSnapshot) ErrorCode() string           { return s.errorCode }
func (s *ClientSnapshot) PendingLogin() *LoginRequest { return s.login }

// RouteLogger receives only opt-in, redacted route diagnostics.
type RouteLogger interface {
	LogRoute(line string)
}

func SetRouteLogger(logger RouteLogger) {
	if logger == nil {
		log.SetRouteDebugSink(nil)
		return
	}
	log.SetRouteDebugSink(logger.LogRoute)
}

func NewClient(statePath string) *Client {
	return &Client{statePath: statePath}
}

// Stop waits for cleanup and must run on an Android worker.
func (c *Client) Stop() bool {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.session.Stop(ctx) == nil
}

// Snapshot keeps state, error code and pending login from the same attempt.
func (c *Client) Snapshot() *ClientSnapshot {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	state := c.session.State()
	view := &ClientSnapshot{
		stage:        state.Diagnostics.Stage,
		failedAt:     state.Diagnostics.FailedAt,
		reason:       state.Diagnostics.Reason,
		onlineMillis: state.Diagnostics.Online().Milliseconds(),
		attemptID:    c.attemptID,
		status:       statusName(state.Status),
		errorCode:    errorCode(state.Err),
	}
	if state.Status == controller.Connecting {
		view.login = c.pendingLoginLocked()
	}
	return view
}

// startSession is called with lifecycle held. Keep the accepted start and its
// ID under the same lock used by Snapshot and by the login handler.
func (c *Client) startSession(ctx context.Context, opts controller.Options) bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	if err := c.session.Start(ctx, opts); err != nil {
		return false
	}
	c.attemptID++
	return true
}

func (c *Client) Status() string { return statusName(c.session.State().Status) }

func statusName(status controller.Status) string {
	switch status {
	case controller.Connecting:
		return "connecting"
	case controller.Connected:
		return "connected"
	case controller.Disconnecting:
		return "disconnecting"
	default:
		return "disconnected"
	}
}

// Retryable reports whether recovery may retry this failure after a connection loss.
func (s *ClientSnapshot) Retryable() bool {
	switch s.errorCode {
	case string(atrust.SetupGateway), string(atrust.SetupResources), string(atrust.SetupTunnel), "connection", "vpn-underlay":
		return true
	default:
		return false
	}
}

// LastError returns a stable code without remote error text.
func (c *Client) LastError() string {
	return errorCode(c.session.State().Err)
}

func errorCode(err error) string {
	info := controller.ClassifyConnectionError(err)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errLoginCanceled):
		return "login-canceled"
	case errors.Is(err, errLoginTimeout):
		return "login-timeout"
	case errors.Is(err, errLoginOrigin):
		return "login-origin"
	case errors.Is(err, errLoginResponse):
		return "login-response"
	case info.SessionInvalid:
		return "session-expired"
	case errors.Is(err, errTUN):
		return "vpn-interface"
	case errors.Is(err, errProtect):
		return "vpn-underlay"
	case info.Certificate:
		return "gateway-certificate"
	case info.Stage != "":
		return string(info.Stage)
	default:
		return "connection"
	}
}

func (c *Client) ClearSession() bool {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	if c.session.State().Status != controller.Disconnected {
		return false
	}
	err := os.Remove(c.statePath)
	return err == nil || errors.Is(err, os.ErrNotExist)
}
