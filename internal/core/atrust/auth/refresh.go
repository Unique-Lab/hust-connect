// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"errors"
)

var ErrSessionInvalid = errors.New("aTrust session is invalid; reauthentication required")

func IsSessionInvalidCode(code int64) bool {
	return code == 10000004 || code == 75500002
}

// Snapshot must be taken after the last HTTP response, which may replace sid.
func (s *Session) Snapshot() (LoginResult, error) {
	sid, cookies := sessionCookies(s)
	if sid == "" {
		return LoginResult{}, ErrSessionInvalid
	}
	return LoginResult{SID: sid, Cookies: cookies}, nil
}

// Refresh maintains an existing session; it never starts an interactive login.
// Calls on the same Session must be serialized with login and other requests.
func (s *Session) Refresh(ctx context.Context) (LoginResult, error) {
	defer s.CloseIdleConnections()
	if _, _, err := s.authConfig(ctx, authRefresh); err != nil {
		return LoginResult{}, err
	}
	return s.Snapshot()
}
