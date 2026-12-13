// SPDX-FileCopyrightText: zju-connect authors
// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"fmt"
	"net/http"

	"github.com/Unique-Lab/hust-connect/internal/core/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/core/log"
)

const httpsOauth2Path = "/passport/v1/auth/httpsOauth2"

func selectOAuth2Info(available []AuthInfo, selectDomain LoginMethod) (AuthInfo, error) {
	domain, err := selectDomain(available)
	if err != nil {
		return AuthInfo{}, err
	}

	var selected AuthInfo
	matches := 0
	for _, candidate := range available {
		if candidate.AuthType == "auth/httpsOauth2" && candidate.LoginDomain == domain {
			selected = candidate
			matches++
		}
	}
	if matches != 1 || domain == "" {
		return AuthInfo{}, fmt.Errorf("expected one OAuth2 method for domain %q, got %d", domain, matches)
	}
	return selected, nil
}

func (s *Session) loginOAuth2(authInfo AuthInfo) error {
	callback, err := s.interactiveHttpsOauth2(authInfo.LoginURL)
	if err != nil {
		return err
	}

	if err := s.httpsOauth2(callback); err != nil {
		return err
	}

	_, _, err = s.authConfig(s.ctx, authAfterOAuth)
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
	log.Infof("auth", "Perform GET /passport/v1/auth/httpsOauth2")

	req, err := http.NewRequestWithContext(s.ctx, http.MethodGet, callback, nil)
	if err != nil {
		return fmt.Errorf("invalid OAuth2 callback request")
	}
	s.setControlHeaders(req)

	prevCheckRedirect := s.client.CheckRedirect
	s.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	defer func() { s.client.CheckRedirect = prevCheckRedirect }()

	resp, err := s.client.Do(req)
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
