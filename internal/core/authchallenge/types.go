// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package authchallenge

import (
	"context"
	"fmt"
)

type ExternalLoginKind string

const ExternalLoginOAuth2 ExternalLoginKind = "oauth2"

type ExternalLoginChallenge struct {
	Context     context.Context
	Kind        ExternalLoginKind
	LoginURL    string
	CallbackURL string
}

type ExternalLoginResponse struct {
	CallbackURL string
}

type Handler interface {
	HandleExternalLogin(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

type HandlerFuncs struct {
	ExternalLogin func(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

func (h HandlerFuncs) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	if h.ExternalLogin == nil {
		return UnsupportedHandler{}.HandleExternalLogin(challenge)
	}
	return h.ExternalLogin(challenge)
}

type UnsupportedHandler struct{}

func (UnsupportedHandler) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	return ExternalLoginResponse{}, fmt.Errorf("unsupported external login challenge: %s", challenge.Kind)
}
