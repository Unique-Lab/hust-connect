// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package authchallenge

import (
	"context"
	"fmt"
)

type CodeKind string

const (
	CodeSMS    CodeKind = "sms"
	CodeTOTP   CodeKind = "totp"
	CodeRadius CodeKind = "radius"
	CodeDevice CodeKind = "device"
)

type CodeChallenge struct {
	Kind                 CodeKind
	Message              string
	CanSkipSecondaryAuth bool
}

type CodeResponse struct {
	Code              string
	SkipSecondaryAuth bool
}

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
	HandleCodeChallenge(CodeChallenge) (CodeResponse, error)
	HandleExternalLogin(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

type HandlerFuncs struct {
	Code          func(CodeChallenge) (CodeResponse, error)
	ExternalLogin func(ExternalLoginChallenge) (ExternalLoginResponse, error)
}

func (h HandlerFuncs) HandleCodeChallenge(challenge CodeChallenge) (CodeResponse, error) {
	if h.Code == nil {
		return UnsupportedHandler{}.HandleCodeChallenge(challenge)
	}
	return h.Code(challenge)
}

func (h HandlerFuncs) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	if h.ExternalLogin == nil {
		return UnsupportedHandler{}.HandleExternalLogin(challenge)
	}
	return h.ExternalLogin(challenge)
}

type UnsupportedHandler struct{}

func (UnsupportedHandler) HandleCodeChallenge(challenge CodeChallenge) (CodeResponse, error) {
	return CodeResponse{}, fmt.Errorf("unsupported authentication code challenge: %s", challenge.Kind)
}

func (UnsupportedHandler) HandleExternalLogin(challenge ExternalLoginChallenge) (ExternalLoginResponse, error) {
	return ExternalLoginResponse{}, fmt.Errorf("unsupported external login challenge: %s", challenge.Kind)
}
