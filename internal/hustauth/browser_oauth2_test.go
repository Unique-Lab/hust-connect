// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Unique-Lab/hust-connect/internal/authchallenge"
)

func findTestChrome() string {
	for _, browser := range browserCandidates() {
		if browser.name != "Chrome" && browser.name != "Chromium" {
			continue
		}
		for _, candidate := range browser.paths {
			if path, err := exec.LookPath(candidate); err == nil {
				return path
			}
		}
	}
	return ""
}

func TestBrowserOAuth2Handoff(t *testing.T) {
	if os.Getenv("HUST_CONNECT_TEST_BROWSER") != "1" {
		t.Skip("set HUST_CONNECT_TEST_BROWSER=1 to run Chrome integration")
	}
	browser := findTestChrome()
	if browser == "" {
		t.Fatal("Chrome or Chromium is required")
	}

	const (
		path  = "/passport/v1/auth/httpsOauth2"
		query = "state=%2f%2B&code=mock%2bcode&extra=one&extra=two"
	)
	var callbackHits, wrongOriginHits, wrongPathHits atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			wrongOriginHits.Add(1)
		}
		http.Redirect(w, r, r.URL.Query().Get("return"), http.StatusFound)
	}))
	defer other.Close()
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			next := url.QueryEscape("https://" + r.Host + path + "-other?code=wrong-path")
			http.Redirect(w, r, other.URL+path+"?code=wrong-origin&return="+next, http.StatusFound)
		case path + "-other":
			wrongPathHits.Add(1)
			http.Redirect(w, r, path+"?"+query, http.StatusFound)
		case "/deny":
			http.Redirect(w, r, path+"?error=access_denied&state=mock", http.StatusFound)
		case "/iframe":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<iframe src="`+path+`?code=iframe"></iframe>`)
		case path:
			callbackHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gateway.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fingerprint := sha256.Sum256(gateway.Certificate().RawSubjectPublicKeyInfo)
	// Trust only the fixture certificate. Both httptest servers use the same certificate.
	options := []string{
		"--headless",
		"--ignore-certificate-errors-spki-list=" + base64.StdEncoding.EncodeToString(fingerprint[:]),
	}
	challenge := authchallenge.ExternalLoginChallenge{LoginURL: gateway.URL + "/login", CallbackURL: gateway.URL + path}
	callback, err := captureOAuth2Callback(ctx, browser, challenge, options...)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := callback, challenge.CallbackURL+"?"+query; got != want {
		t.Fatalf("callback = %q, want %q", got, want)
	}
	if origin, wrongPath, gateway := wrongOriginHits.Load(), wrongPathHits.Load(), callbackHits.Load(); origin != 1 || wrongPath != 1 || gateway != 0 {
		t.Fatalf("browser requests: wrong origin = %d, wrong path = %d, gateway callback = %d", origin, wrongPath, gateway)
	}

	challenge.LoginURL = gateway.URL + "/deny"
	if callback, err := captureOAuth2Callback(ctx, browser, challenge, options...); callback != "" || err == nil || err.Error() != "the school declined OAuth2 authorization; restart login" {
		t.Fatalf("denial: callback = %q, err = %v", callback, err)
	}
	challenge.LoginURL = gateway.URL + "/iframe"
	if callback, err := captureOAuth2Callback(ctx, browser, challenge, options...); callback != "" || err == nil || err.Error() != "the school callback was not a top-level HTTPS GET navigation" {
		t.Fatalf("subframe: callback = %q, err = %v", callback, err)
	}
	if got := callbackHits.Load(); got != 0 {
		t.Fatalf("browser sent %d callbacks to the gateway", got)
	}
}
