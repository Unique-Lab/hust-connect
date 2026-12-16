// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/hustauth"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
)

var (
	errLoginCanceled = errors.New("login canceled")
	errLoginTimeout  = errors.New("login timed out")
	errLoginOrigin   = errors.New("login origin rejected")
	errLoginResponse = errors.New("login response rejected")
)

// LoginRequest is an immutable view of one pending OAuth login.
type LoginRequest struct {
	id       int64
	login    string
	callback string
	qrState  string
	code     []byte
}

func (r *LoginRequest) QRState() string  { return r.qrState }
func (r *LoginRequest) CodePNG() []byte  { return bytes.Clone(r.code) }
func (r *LoginRequest) AttemptID() int64 { return r.id }
func (r *LoginRequest) LoginURL() string { return r.login }
func (r *LoginRequest) MatchesCallback(raw string) bool {
	return authchallenge.MatchesOAuth2Callback(raw, r.callback)
}

func AllowLoginNavigation(raw string) bool {
	return caslogin.IsCASNavigation(raw)
}

type loginAttempt struct {
	request  *LoginRequest
	ctx      context.Context
	result   chan loginResult
	stopQR   context.CancelFunc
	checkNow chan struct{}
}

type loginResult struct {
	callback string
	err      error
}

func (c *Client) handleLogin(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	if !AllowLoginNavigation(challenge.LoginURL) ||
		!authchallenge.MatchesOAuth2Callback(challenge.CallbackURL, challenge.CallbackURL) {
		return authchallenge.ExternalLoginResponse{}, errLoginOrigin
	}
	ctx, cancel := context.WithTimeoutCause(challenge.Context, 5*time.Minute, errLoginTimeout)
	defer cancel()
	c.loginMu.Lock()
	attempt := &loginAttempt{
		request: &LoginRequest{login: challenge.LoginURL, callback: challenge.CallbackURL},
		ctx:     ctx,
		result:  make(chan loginResult, 1),
	}
	c.pending = attempt
	c.selectLoginLocked(attempt, true)
	c.loginMu.Unlock()
	defer func() {
		c.loginMu.Lock()
		defer c.loginMu.Unlock()
		if c.pending == attempt {
			c.pending = nil
		}
	}()

	select {
	case <-ctx.Done():
		return authchallenge.ExternalLoginResponse{}, context.Cause(ctx)
	case result := <-attempt.result:
		if err := context.Cause(ctx); err != nil {
			return authchallenge.ExternalLoginResponse{}, err
		}
		return authchallenge.ExternalLoginResponse{CallbackURL: result.callback}, result.err
	}
}

func (c *Client) pendingLoginLocked() *LoginRequest {
	if c.pending == nil || c.pending.ctx.Err() != nil {
		return nil
	}
	return c.pending.request
}

// SelectLogin replaces the current presentation without extending the login deadline.
func (c *Client) SelectLogin(id int64, qr bool) bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	if current := c.pendingLoginLocked(); current == nil || current.id != id {
		return false
	}
	c.selectLoginLocked(c.pending, qr)
	return true
}

func (c *Client) selectLoginLocked(a *loginAttempt, qr bool) {
	if a.stopQR != nil {
		a.stopQR()
		a.stopQR = nil
		a.checkNow = nil
	}
	c.nextLogin++
	r := &LoginRequest{id: c.nextLogin, login: a.request.login, callback: a.request.callback}
	a.request = r
	if !qr {
		return
	}
	r.qrState = "loading"
	ctx, cancel := context.WithCancel(a.ctx)
	a.stopQR = cancel
	a.checkNow = make(chan struct{}, 1)
	go c.runQR(ctx, *r, a.checkNow)
}

// CheckLogin requests one extra poll on resume without blocking Android's main thread.
func (c *Client) CheckLogin(id int64) {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	if r := c.pendingLoginLocked(); r == nil || r.id != id || r.qrState != "ready" {
		return
	}
	select {
	case c.pending.checkNow <- struct{}{}:
	default:
	}
}

func (c *Client) runQR(ctx context.Context, r LoginRequest, checkNow <-chan struct{}) {
	publish := func(state string, code []byte) {
		c.loginMu.Lock()
		defer c.loginMu.Unlock()
		if current := c.pendingLoginLocked(); current != nil && current.id == r.id {
			next := r
			next.qrState, next.code = state, code
			c.pending.request = &next
		}
	}
	handler, err := hustauth.NewQRHandler(checkNow, func(ctx context.Context, img image.Image) (func(), error) {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			return nil, err
		}
		publish("ready", buf.Bytes())
		return nil, nil
	})
	if err == nil {
		var response authchallenge.ExternalLoginResponse
		response, err = handler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
			Context: ctx, LoginURL: r.login, CallbackURL: r.callback,
		})
		if err == nil && c.submitCallback(r.id, response.CallbackURL, true) {
			return
		}
	}
	if ctx.Err() == nil {
		publish("failed", nil)
	}
}

func (c *Client) SubmitOAuthCallback(id int64, raw string) bool {
	return c.submitCallback(id, raw, false)
}

func (c *Client) submitCallback(id int64, raw string, qr bool) bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	attempt := c.pending
	if attempt == nil || attempt.request.id != id || attempt.ctx.Err() != nil ||
		(attempt.request.qrState != "") != qr || !attempt.request.MatchesCallback(raw) {
		return false
	}
	c.pending = nil
	if err := authchallenge.ValidateOAuth2Callback(raw, attempt.request.callback); err != nil {
		attempt.result <- loginResult{err: errLoginResponse}
		return false
	}
	attempt.result <- loginResult{callback: raw}
	return true
}

func (c *Client) CancelLogin(id int64) bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	attempt := c.pending
	if attempt == nil || attempt.request.id != id || attempt.ctx.Err() != nil {
		return false
	}
	c.pending = nil
	attempt.result <- loginResult{err: errLoginCanceled}
	return true
}
