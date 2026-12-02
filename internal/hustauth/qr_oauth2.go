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
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/HIkaede/hust-connect/internal/core/authchallenge"
	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

const hustCASEndpoint = "https://pass.hust.edu.cn/cas"

func (h *handler) qrOAuth2(ctx context.Context, challenge authchallenge.ExternalLoginChallenge) (authchallenge.ExternalLoginResponse, error) {
	login, err := url.Parse(challenge.LoginURL)
	if err != nil || !isHUSTCAS(login) || login.EscapedPath() != "/cas/login" {
		return authchallenge.ExternalLoginResponse{}, errors.New("QR login requires the HUST CAS login page")
	}

	service := login.Query().Get("service")
	authorize, err := url.Parse(service)
	if err != nil || !isHUSTCAS(authorize) || authorize.EscapedPath() != "/cas/oauth2.0/authorize" ||
		!authchallenge.MatchesOAuth2Callback(authorize.Query().Get("redirect_uri"), challenge.CallbackURL) {
		return authchallenge.ExternalLoginResponse{}, errors.New("invalid HUST OAuth2 authorization service")
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return authchallenge.ExternalLoginResponse{}, errors.New("could not initialize the HUST QR login session")
	}
	session := &hustQRSession{
		client: &http.Client{
			Jar:     jar,
			Timeout: 12 * time.Second,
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
	if _, err := rand.Read(nonce[:]); err != nil {
		return authchallenge.ExternalLoginResponse{}, fmt.Errorf("generate QR identifier: %w", err)
	}
	nonce[6] = nonce[6]&0x0f | 0x40
	nonce[8] = nonce[8]&0x3f | 0x80
	id := fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	qrURL := hustCASEndpoint + "/qyQrLogin?" + url.Values{"uuid": {id}, "service": {service}}.Encode()
	callback, err := h.presentAndWaitForQR(ctx, session, qrURL, id)
	return authchallenge.ExternalLoginResponse{CallbackURL: callback}, err
}

func (h *handler) presentAndWaitForQR(ctx context.Context, session *hustQRSession, qrURL, id string) (string, error) {
	img, err := renderHUSTQR(qrURL)
	if err != nil {
		return "", err
	}
	dismiss, err := h.presentQR(ctx, img)
	if dismiss != nil {
		defer dismiss()
	}
	if err != nil {
		return "", err
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	return session.waitForQR(ctx, ticker.C, id)
}

func (s *hustQRSession) waitForQR(ctx context.Context, ticks <-chan time.Time, id string) (string, error) {
	for {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("HUST QR login ended: %w", ctx.Err())
		case <-ticks:
			redirect, err := s.poll(ctx, id)
			if err != nil {
				return "", err
			}
			if redirect != "" {
				return s.follow(ctx, redirect)
			}
		}
	}
}

func isHUSTCAS(u *url.URL) bool {
	return u.Scheme == "https" && strings.EqualFold(u.Hostname(), "pass.hust.edu.cn") &&
		(u.Port() == "" || u.Port() == "443") && u.User == nil &&
		strings.HasPrefix(u.EscapedPath(), "/cas/")
}

type hustQRSession struct {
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
		if authchallenge.MatchesOAuth2Callback(next.String(), s.callback) {
			// The aTrust session must be the first client to redeem the code.
			if err := authchallenge.ValidateOAuth2Callback(next.String(), s.callback); err != nil {
				return "", err
			}
			return next.String(), nil
		}
		if !isHUSTCAS(next) {
			return "", errors.New("HUST authorization redirected outside CAS and the expected VPN callback")
		}
		resp, err := s.get(ctx, next.String(), false)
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
	req.Header.Set("User-Agent", "hust-connect/dev")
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

func renderHUSTQR(payload string) (image.Image, error) {
	code, err := qr.Encode(payload, qr.L, qr.Auto)
	if err != nil {
		return nil, errors.New("could not encode the HUST login QR")
	}
	const pixel, margin = 8, 4 * 8
	size := code.Bounds().Dx() * pixel
	scaled, err := barcode.Scale(code, size, size)
	if err != nil {
		return nil, fmt.Errorf("scale HUST login QR: %w", err)
	}
	img := image.NewGray(image.Rect(0, 0, size+2*margin, size+2*margin))
	draw.Draw(img, img.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(margin, margin, margin+size, margin+size), scaled, image.Point{}, draw.Src)
	return img, nil
}

func presentCLIQR(output io.Writer, img image.Image) (func(), error) {
	path, err := saveHUSTQR(img)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(output, "Open the PNG and scan it with WeCom: %s\nWaiting for HUST authorization (Ctrl+C cancels).\n", path)
	return func() { _ = os.Remove(path) }, nil
}

func saveHUSTQR(img image.Image) (string, error) {
	file, err := os.CreateTemp("", "hust-connect-qr-*.png")
	if err != nil {
		return "", fmt.Errorf("create HUST login QR file: %w", err)
	}
	if err := errors.Join(png.Encode(file, img), file.Close()); err != nil {
		_ = os.Remove(file.Name())
		return "", fmt.Errorf("write HUST login QR file: %w", err)
	}
	return file.Name(), nil
}
