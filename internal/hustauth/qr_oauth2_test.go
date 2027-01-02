// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"bytes"
	"context"
	"errors"
	"image"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
	"github.com/Unique-Lab/hust-connect/internal/hustauth/caslogin"
	"github.com/Unique-Lab/hust-connect/internal/version"
	"github.com/boombuler/barcode/qr"
)

const hustVPNCallback = "https://vpn.example/passport/v1/auth/httpsOauth2"

type qrRoundTripFunc func(*http.Request) (*http.Response, error)

func (f qrRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestHUSTQRCallbackHandoff(t *testing.T) {
	const callback = hustVPNCallback + "?code=mock%2bcode&state=mock%2fstate"
	login, err := url.Parse(hustCASEndpoint + "/login?service=" + url.QueryEscape(hustCASEndpoint+"/oauth2.0/authorize?client_id=vpn"))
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
				if req.Header.Get("User-Agent") != "hust-connect/"+version.String() {
					t.Fatal("QR requests must identify the client")
				}
				if !caslogin.IsCAS(req.URL) {
					t.Fatalf("unexpected outbound request to %s", req.URL.Host)
				}
				response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
				switch req.URL.Path {
				case "/cas/login":
					if polls > 0 {
						cookie, err := req.Cookie("SSO")
						if err != nil || cookie.Value != "mock" || req.URL.String() != login.String() {
							t.Fatal("did not resume the original login with the scanned session")
						}
						response.StatusCode = http.StatusFound
						response.Header.Set("Location", "/cas/oauth2.0/authorize?ticket=mock")
						break
					}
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
						response.Header.Set("Set-Cookie", "SSO=mock; Path=/cas; Secure")
						response.Body = io.NopCloser(strings.NewReader(`{"redirect_url":"http://one.hust.edu.cn/"}`))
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
	got, err := session.waitForQR(ctx, time.Millisecond, "mock-uuid")
	if err != nil || got != callback || requests != 5 {
		t.Fatalf("callback = %q, error = %v, requests = %d", got, err, requests)
	}
	for _, bad := range []string{
		"https://external.example/cas/callback",
		"http://one.hust.edu.cn/",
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

func TestCLIQRRedirected(t *testing.T) {
	const id = "00112233445546778899aabbccddeeff"
	payload := qrLoginURL(id)
	if payload != hustCASEndpoint+"/qyQrLogin?uuid="+id {
		t.Fatalf("unexpected QR URL: %s", payload)
	}
	code, err := qr.Encode(payload, qr.L, qr.Auto)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != 76 || code.Bounds().Dx() != 33 {
		t.Fatalf("QR bytes=%d bounds=%v", len(payload), code.Bounds())
	}
	var output bytes.Buffer
	h, err := NewHandler("qr", 0, &output)
	if err != nil {
		t.Fatal(err)
	}
	dismiss, err := h.(*handler).presentQR(context.Background(), code)
	if err != nil {
		t.Fatal(err)
	}
	if dismiss == nil {
		t.Fatal("expected PNG fallback")
	}
	defer dismiss()
	if strings.Contains(output.String(), "\x1b") || !strings.HasPrefix(output.String(), "Open the PNG") {
		t.Errorf("unexpected output: %q", output.String())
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
	callback, err := h.(*handler).presentAndWaitForQR(ctx, &hustQRSession{}, "mock")
	if callback != "" || !errors.Is(err, context.Canceled) || dismissed != 1 {
		t.Fatalf("callback = %q, error = %v, dismissals = %d", callback, err, dismissed)
	}
}

func TestHUSTQRWaitTimeout(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	session := hustQRSession{}
	callback, err := session.waitForQR(ctx, time.Hour, "mock-uuid")
	if callback != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed out QR returned %q, %v", callback, err)
	}
}

func TestQRBypassesLocalProxy(t *testing.T) {
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	login := hustCASEndpoint + "/login?service=" + url.QueryEscape(hustCASEndpoint+"/oauth2.0/authorize?redirect_uri="+url.QueryEscape(hustVPNCallback))
	for _, addr := range []string{"127.0.0.1:1081", "127.0.0.1:9080", "external.test:3128"} {
		tr := original.(*http.Transport).Clone()
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr})
		dialed := make(chan string, 1)
		tr.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			dialed <- target
			return nil, errors.New("offline")
		}
		http.DefaultTransport = tr
		_, err := new(handler).qrOAuth2(t.Context(), authchallenge.ExternalLoginChallenge{LoginURL: login, CallbackURL: hustVPNCallback})
		select {
		case target := <-dialed:
			if target != "pass.hust.edu.cn:443" {
				t.Fatalf("proxy %s: dialed %s", addr, target)
			}
		default:
			t.Fatalf("no CAS dial: %v", err)
		}
	}
}

func TestQRForegroundCheckDoesNotWaitForTicker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	check := make(chan struct{}, 1)
	check <- struct{}{}
	login, _ := url.Parse(hustCASEndpoint + "/login")
	const callback = hustVPNCallback + "?code=synthetic"
	session := hustQRSession{
		login: login, callback: hustVPNCallback, checkNow: check,
		client: &http.Client{Transport: qrRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/cas/checkQRCodeScan" {
				t.Fatalf("unexpected request path %s", req.URL.Path)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"redirect_url":"` + callback + `"}`))}, nil
		})},
	}
	got, err := session.waitForQR(ctx, time.Hour, "mock-uuid")
	if err != nil || got != callback {
		t.Fatalf("foreground check failed: %v", err)
	}
}
