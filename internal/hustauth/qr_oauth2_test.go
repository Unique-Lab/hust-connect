// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"errors"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

const hustVPNCallback = "https://vpn.example/passport/v1/auth/httpsOauth2"

type qrRoundTripFunc func(*http.Request) (*http.Response, error)

func (f qrRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHUSTQRCallbackHandoff(t *testing.T) {
	const callback = hustVPNCallback + "?code=mock%2bcode&state=mock%2fstate"
	login, err := url.Parse(hustCASEndpoint + "/login")
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	polls := 0
	requests := 0
	session := hustQRSession{
		login:    login,
		callback: hustVPNCallback,
		client: &http.Client{
			Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: qrRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Header.Get("User-Agent") != "hust-connect/dev" {
					t.Fatal("QR requests must identify the client")
				}
				if !isHUSTCAS(req.URL) {
					t.Fatalf("unexpected outbound request to %s", req.URL.Host)
				}
				response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
				switch req.URL.Path {
				case "/cas/login":
					response.Header.Set("Set-Cookie", "JSESSIONID=mock-session; Path=/cas; Secure")
					response.Body = io.NopCloser(strings.NewReader(`<script src="/cas/comm/hust/js/login-qrcode.js"></script>`))
				case "/cas/checkQRCodeScan":
					polls++
					cookie, err := req.Cookie("JSESSIONID")
					if err != nil || cookie.Value != "mock-session" || req.URL.Query().Get("uuid") != "mock-uuid" ||
						req.Header.Get("X-Requested-With") != "XMLHttpRequest" {
						t.Fatal("poll lost its CAS session or QR identifier")
					}
					if polls == 2 {
						response.Body = io.NopCloser(strings.NewReader(`{"redirect_url":"/cas/oauth2.0/authorize?ticket=mock"}`))
					}
				case "/cas/oauth2.0/authorize":
					response.StatusCode = http.StatusFound
					response.Header.Set("Location", callback)
				default:
					t.Fatalf("unexpected path %s", req.URL.Path)
				}
				return response, nil
			}),
		},
	}
	ctx := context.Background()
	if err := session.start(ctx); err != nil {
		t.Fatal(err)
	}
	ticks := make(chan time.Time, 2)
	ticks <- time.Now()
	ticks <- time.Now()
	got, err := session.waitForQR(ctx, ticks, "mock-uuid")
	if err != nil || got != callback || requests != 4 {
		t.Fatalf("callback = %q, error = %v, requests = %d", got, err, requests)
	}
	for _, bad := range []string{
		"https://external.example/cas/callback",
		hustVPNCallback + "/extra?code=mock",
		hustVPNCallback + "?error=access_denied",
		hustVPNCallback + "?code=one&code=two",
		"http://pass.hust.edu.cn/cas/login",
	} {
		if _, err := session.follow(ctx, bad); err == nil {
			t.Fatalf("unexpected redirect accepted: %s", bad)
		}
	}
}

func TestSaveHUSTQR(t *testing.T) {
	img, err := renderHUSTQR("https://pass.hust.edu.cn/cas/qyQrLogin?uuid=mock")
	if err != nil {
		t.Fatal(err)
	}
	path, err := saveHUSTQR(img)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Errorf("QR image mode = %o", info.Mode().Perm())
	}
	if _, err := png.Decode(file); err != nil {
		t.Fatal(err)
	}
}

func TestDesktopQRDismissedOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dismissed := 0
	h, err := NewDesktopHandler("qr", time.Second, "", func(presentationCtx context.Context, img image.Image) (func(), error) {
		if presentationCtx != ctx || img.Bounds().Empty() {
			t.Fatal("presenter did not receive the QR image and its context")
		}
		cancel()
		return func() { dismissed++ }, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	callback, err := h.(*handler).presentAndWaitForQR(ctx, &hustQRSession{}, "https://pass.hust.edu.cn/cas/qyQrLogin?uuid=mock", "mock")
	if callback != "" || !errors.Is(err, context.Canceled) || dismissed != 1 {
		t.Fatalf("callback = %q, error = %v, dismissals = %d", callback, err, dismissed)
	}
}

func TestHUSTQRWaitTimeout(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	session := hustQRSession{}
	callback, err := session.waitForQR(ctx, nil, "mock-uuid")
	if callback != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed out QR returned %q, %v", callback, err)
	}
}
