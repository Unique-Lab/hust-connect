// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"fmt"
	"net/http"

	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
	"github.com/HIkaede/hust-connect/internal/core/log"
)

const httpsOauth2Path = "/passport/v1/auth/httpsOauth2"

type HTTPSOauth2Login struct {
	Domain       string
	SelectDomain func([]AuthInfo) (string, error)
}

func (m HTTPSOauth2Login) AuthType() string {
	return "auth/httpsOauth2"
}

func (m HTTPSOauth2Login) selectAuthInfo(available []AuthInfo) (AuthInfo, error) {
	domain := m.Domain
	if m.SelectDomain != nil {
		selected, err := m.SelectDomain(available)
		if err != nil {
			return AuthInfo{}, err
		}
		domain = selected
	}

	var selected AuthInfo
	matches := 0
	for _, candidate := range available {
		if candidate.AuthType == m.AuthType() && candidate.LoginDomain == domain {
			selected = candidate
			matches++
		}
	}
	if matches != 1 || domain == "" {
		return AuthInfo{}, fmt.Errorf("expected one OAuth2 method for domain %q, got %d", domain, matches)
	}
	return selected, nil
}

func (m HTTPSOauth2Login) login(s *Session, authInfo AuthInfo) error {
	callback, err := s.interactiveHttpsOauth2(authInfo.LoginURL)
	if err != nil {
		return err
	}

	if err := s.httpsOauth2(callback); err != nil {
		return err
	}

	_, _, err = s.authConfig(true, false)
	return err
}

func (s *Session) interactiveHttpsOauth2(loginURL string) (string, error) {
	response, err := s.challengeHandler.HandleExternalLogin(authchallenge.ExternalLoginChallenge{
		Context:     s.ctx,
		Kind:        authchallenge.ExternalLoginOAuth2,
		LoginURL:    loginURL,
		CallbackURL: s.baseURL + httpsOauth2Path,
	})
	if err != nil {
		return "", err
	}

	return response.CallbackURL, nil
}

func (s *Session) httpsOauth2(callback string) error {
	if err := authchallenge.ValidateOAuth2Callback(callback, s.baseURL+httpsOauth2Path); err != nil {
		return err
	}
	log.Println("Perform GET /passport/v1/auth/httpsOauth2")

	req, err := http.NewRequest("GET", callback, nil)
	if err != nil {
		return fmt.Errorf("invalid OAuth2 callback request")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	prevCheckRedirect := s.client.CheckRedirect
	s.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	defer func() { s.client.CheckRedirect = prevCheckRedirect }()

	resp, err := s.request(req)
	if err != nil {
		return fmt.Errorf("OAuth2 callback request failed. Restart login to obtain a new authorization code")
	}
	defer resp.Body.Close()

	if resp.StatusCode != 302 {
		return fmt.Errorf("gateway rejected the OAuth2 callback (HTTP %d). Restart login to obtain a new authorization code", resp.StatusCode)
	}

	ticket, err := parsePortalTicketFromRedirect(resp.Header.Get("Location"), s.baseHost)
	if err != nil {
		return fmt.Errorf("gateway did not return an OAuth2 portal ticket. Restart login to obtain a new authorization code")
	}

	s.ticket = ticket
	return nil
}
