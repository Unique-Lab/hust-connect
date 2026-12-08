// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package mobile

import (
	"context"
	"errors"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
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
}

func (r *LoginRequest) AttemptID() int64 { return r.id }
func (r *LoginRequest) LoginURL() string { return r.login }
func (r *LoginRequest) MatchesCallback(raw string) bool {
	return authchallenge.MatchesOAuth2Callback(raw, r.callback)
}

func AllowLoginNavigation(raw string) bool {
	return caslogin.IsCASNavigation(raw)
}

type loginAttempt struct {
	request *LoginRequest
	ctx     context.Context
	result  chan loginResult
}

type loginResult struct {
	callback string
	err      error
}

func (c *Client) handleLogin(challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	if challenge.Kind != authchallenge.ExternalLoginOAuth2 {
		return authchallenge.UnsupportedHandler{}.HandleExternalLogin(challenge)
	}
	if !AllowLoginNavigation(challenge.LoginURL) ||
		!authchallenge.MatchesOAuth2Callback(challenge.CallbackURL, challenge.CallbackURL) {
		return authchallenge.ExternalLoginResponse{}, errLoginOrigin
	}
	ctx, cancel := context.WithTimeoutCause(challenge.Context, 5*time.Minute, errLoginTimeout)
	defer cancel()
	c.loginMu.Lock()
	c.nextLogin++
	attempt := &loginAttempt{
		request: &LoginRequest{id: c.nextLogin, login: challenge.LoginURL, callback: challenge.CallbackURL},
		ctx:     ctx,
		result:  make(chan loginResult, 1),
	}
	c.pending = attempt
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

func (c *Client) PendingLogin() *LoginRequest {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	return c.pendingLoginLocked()
}

func (c *Client) pendingLoginLocked() *LoginRequest {
	if c.pending == nil || c.pending.ctx.Err() != nil {
		return nil
	}
	return c.pending.request
}

func (c *Client) SubmitOAuthCallback(id int64, raw string) bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	attempt := c.pending
	if attempt == nil || attempt.request.id != id || attempt.ctx.Err() != nil ||
		!attempt.request.MatchesCallback(raw) {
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
