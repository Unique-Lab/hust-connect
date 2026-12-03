// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

// Package mobile exposes the Go core to Android through gomobile.
package mobile

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/HIkaede/hust-connect/internal/controller"
	"github.com/HIkaede/hust-connect/internal/core/atrust"
	"github.com/HIkaede/hust-connect/internal/core/atrust/auth"
	"github.com/HIkaede/hust-connect/internal/core/log"
)

// Client owns one Go connection and its Android-private session file.
type Client struct {
	statePath string
	session   controller.Controller
	lifecycle sync.Mutex
	loginMu   sync.Mutex
	nextID    int64
	pending   *loginAttempt
}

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

func (c *Client) Status() string {
	switch c.session.State().Status {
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

// LastError returns a stable code without remote error text.
func (c *Client) LastError() string {
	err := c.session.State().Err
	var certErr *tls.CertificateVerificationError
	var setupErr *atrust.SetupError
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
	case errors.Is(err, auth.ErrSessionInvalid):
		return "session-expired"
	case errors.Is(err, errTUN):
		return "vpn-interface"
	case errors.Is(err, errProtect):
		return "vpn-underlay"
	case errors.As(err, &certErr):
		return "gateway-certificate"
	case errors.As(err, &setupErr):
		return string(setupErr.Stage)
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
