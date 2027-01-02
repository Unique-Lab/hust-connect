// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
	"github.com/Unique-Lab/hust-connect/internal/version"
	"github.com/boombuler/barcode/qr"
)

const hustCASEndpoint = "https://pass.hust.edu.cn/cas"

func (h *handler) qrOAuth2(ctx context.Context, challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	login, err := url.Parse(challenge.LoginURL)
	if err != nil || !caslogin.IsCAS(login) || login.EscapedPath() != "/cas/login" {
		return authchallenge.ExternalLoginResponse{}, errors.New("QR login requires the HUST CAS login page")
	}

	authorize, err := url.Parse(login.Query().Get("service"))
	if err != nil || !caslogin.IsCAS(authorize) || authorize.EscapedPath() != "/cas/oauth2.0/authorize" ||
		!authchallenge.MatchesOAuth2Callback(authorize.Query().Get("redirect_uri"), challenge.CallbackURL) {
		return authchallenge.ExternalLoginResponse{}, errors.New("invalid HUST OAuth2 authorization service")
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return authchallenge.ExternalLoginResponse{}, errors.New("could not initialize the HUST QR login session")
	}
	// Before authentication the local proxy may already be listening
	// but cannot serve requests. Keep all CAS exchanges direct.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	session := &hustQRSession{
		checkNow: h.checkNow,
		client: &http.Client{
			Transport: transport,
			Jar:       jar,
			Timeout:   12 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		login:    login,
		callback: challenge.CallbackURL,
	}
	if err := session.start(ctx); err != nil {
		return authchallenge.ExternalLoginResponse{}, err
	}

	var nonce [16]byte
	rand.Read(nonce[:])
	// Keep the UUIDv4 bits while omitting the separators in the QR payload.
	nonce[6] = nonce[6]&0x0f | 0x40
	nonce[8] = nonce[8]&0x3f | 0x80
	id := fmt.Sprintf("%x", nonce)
	callback, err := h.presentAndWaitForQR(ctx, session, id)
	return authchallenge.ExternalLoginResponse{CallbackURL: callback}, err
}

func qrLoginURL(id string) string {
	return hustCASEndpoint + "/qyQrLogin?uuid=" + id
}

func (h *handler) presentAndWaitForQR(ctx context.Context, session *hustQRSession, id string) (string, error) {
	code, err := qr.Encode(qrLoginURL(id), qr.L, qr.Auto)
	if err != nil {
		return "", errors.New("could not encode the HUST login QR")
	}
	dismiss, err := h.presentQR(ctx, code)
	if dismiss != nil {
		defer dismiss()
	}
	if err != nil {
		return "", err
	}

	return session.waitForQR(ctx, 3*time.Second, id)
}

func (s *hustQRSession) waitForQR(ctx context.Context, interval time.Duration, id string) (string, error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("HUST QR login ended: %w", ctx.Err())
		case <-s.checkNow:
			// Restart the interval so a scheduled tick won't immediately repeat the check.
			ticker.Reset(interval)
		case <-ticker.C:
		}
		redirect, err := s.poll(ctx, id)
		if err != nil {
			return "", err
		}
		switch redirect {
		case "":
			continue
		case "http://one.hust.edu.cn/", "https://one.hust.edu.cn/", "http://one.hust.edu.cn", "https://one.hust.edu.cn":
			// Without a service, CAS sets the login cookie and points to the portal.
			// Resume the validated OAuth2 login once without visiting the portal.
			redirect = s.login.String()
		}
		return s.follow(ctx, redirect)
	}
}

type hustQRSession struct {
	checkNow <-chan struct{}
	client   *http.Client
	login    *url.URL
	callback string
}

func (s *hustQRSession) start(ctx context.Context) error {
	resp, err := s.get(ctx, s.login.String(), false)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HUST CAS login page returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil || !bytes.Contains(body, []byte("/cas/comm/hust/js/login-qrcode.js")) {
		return errors.New("HUST CAS page did not provide its QR login interface")
	}
	// The official page sets this cookie from the URL fragment before polling.
	s.client.Jar.SetCookies(s.login, []*http.Cookie{{Name: "cas_hash", Value: "", Path: "/cas"}})
	return nil
}

func (s *hustQRSession) poll(ctx context.Context, id string) (string, error) {
	query := url.Values{"uuid": {id}, "random": {strconv.FormatInt(time.Now().UnixNano(), 10)}}
	resp, err := s.get(ctx, hustCASEndpoint+"/checkQRCodeScan?"+query.Encode(), true)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HUST QR status request returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", errors.New("could not read HUST QR status")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return "", nil
	}
	var result struct {
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.Unmarshal(body, &result); err != nil || result.RedirectURL == "" {
		return "", errors.New("HUST QR status response did not contain an authorization redirect")
	}
	return result.RedirectURL, nil
}

func (s *hustQRSession) follow(ctx context.Context, location string) (string, error) {
	base := s.login
	for range 10 {
		next, err := base.Parse(location)
		if err != nil {
			return "", errors.New("invalid HUST authorization redirect")
		}
		target := next.String()
		if authchallenge.MatchesOAuth2Callback(target, s.callback) {
			// The aTrust session must be the first client to redeem the code.
			if err := authchallenge.ValidateOAuth2Callback(target, s.callback); err != nil {
				return "", err
			}
			return target, nil
		}
		if !caslogin.IsCAS(next) {
			return "", errors.New("HUST authorization redirected outside CAS and the expected VPN callback")
		}
		resp, err := s.get(ctx, target, false)
		if err != nil {
			return "", err
		}
		_ = resp.Body.Close()
		location = resp.Header.Get("Location")
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			if location == "" {
				return "", errors.New("HUST authorization redirect lacked a destination")
			}
		default:
			return "", fmt.Errorf("HUST authorization stopped before the VPN callback (HTTP %d)", resp.StatusCode)
		}
		base = next
	}
	return "", errors.New("too many redirects during HUST authorization")
}

func (s *hustQRSession) get(ctx context.Context, address string, poll bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("invalid HUST QR login request")
	}
	req.Header.Set("User-Agent", "hust-connect/"+version.String())
	if poll {
		req.Header.Set("Referer", s.login.String())
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set("Accept", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("HUST QR login ended: %w", ctx.Err())
		}
		return nil, errors.New("could not reach the HUST CAS server for QR login")
	}
	return resp, nil
}
