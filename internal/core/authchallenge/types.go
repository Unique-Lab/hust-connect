// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package authchallenge

import (
	"context"
	"errors"
)

type ExternalLoginChallenge struct {
	Context     context.Context
	LoginURL    string
	CallbackURL string
}

type ExternalLoginResponse struct {
	CallbackURL string
}

type Handler interface {
	HandleExternalLogin(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

var ErrUnsupported = errors.New("unsupported external login challenge: oauth2")

type HandlerFunc func(ExternalLoginChallenge) (ExternalLoginResponse, error)

func (h HandlerFunc) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	if h == nil {
		return ExternalLoginResponse{}, ErrUnsupported
	}
	return h(challenge)
}
