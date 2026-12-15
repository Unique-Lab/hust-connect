// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.content.Context;
import android.graphics.Bitmap;
import android.net.http.SslError;
import android.webkit.CookieManager;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.ByteArrayInputStream;
import java.util.Collections;

import mobile.Client;
import mobile.LoginRequest;
import mobile.Mobile;

final class LoginPage extends LinearLayout {
    private final Client client;
    private final LoginRequest request;
    private final Runnable update;
    private final ViewGroup frame;
    private final WebView browser;
    private final TextView errorMessage;
    private final View progress;
    private boolean browserClosed;

    LoginPage(Context context, Client client, LoginRequest request, Runnable update) {
        super(context);
        this.client = client;
        this.request = request;
        this.update = update;
        setOrientation(VERTICAL);

        WebView.setWebContentsDebuggingEnabled(false);
        inflate(context, R.layout.login_page, this);
        findViewById(R.id.login_close).setOnClickListener(view -> cancel());
        errorMessage = findViewById(R.id.login_error);
        progress = findViewById(R.id.login_progress);
        frame = findViewById(R.id.login_frame);
        frame.setClipToOutline(true);
        browser = findViewById(R.id.login_browser);
        browser.setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        CookieManager.getInstance().setAcceptThirdPartyCookies(browser, false);
        WebSettings settings = browser.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        findViewById(R.id.login_refresh).setOnClickListener(view -> {
            if (browserClosed) return;
            if (errorMessage.getVisibility() == VISIBLE) {
                browser.loadUrl(request.loginURL());
            } else {
                browser.reload();
            }
        });
        browser.setWebViewClient(new LoginWebViewClient());
        browser.loadUrl(request.loginURL());
    }

    long attemptID() { return request.attemptID(); }

    void cancel() {
        client.cancelLogin(attemptID());
        update.run();
    }

    private void showError(int message) {
        if (browserClosed) return;
        progress.setVisibility(GONE);
        errorMessage.setText(message);
        errorMessage.setVisibility(VISIBLE);
    }

    void close() {
        if (!browserClosed) {
            browserClosed = true;
            browser.stopLoading();
            frame.removeView(browser);
            browser.destroy();
        }
    }

    private final class LoginWebViewClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest navigation) {
            String url = navigation.getUrl().toString();
            if (request.matchesCallback(url)) {
                if (navigation.isForMainFrame() && "GET".equals(navigation.getMethod())) {
                    client.submitOAuthCallback(attemptID(), url);
                    post(update);
                }
                return true;
            }
            if (navigation.isForMainFrame() && !Mobile.allowLoginNavigation(url)) {
                showError(R.string.sign_in_unsupported_address);
                return true;
            }
            return !"https".equals(navigation.getUrl().getScheme());
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest resource) {
            String url = resource.getUrl().toString();
            if (request.matchesCallback(url) || !"https".equals(resource.getUrl().getScheme())
                    || (resource.isForMainFrame() && !Mobile.allowLoginNavigation(url))) {
                return new WebResourceResponse("text/plain", "UTF-8", 403, "Blocked",
                        Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
            }
            return null;
        }

        @Override
        public void onPageStarted(WebView view, String url, Bitmap favicon) {
            if (!Mobile.allowLoginNavigation(url)) {
                view.stopLoading();
                showError(R.string.sign_in_unsupported_address);
                return;
            }
            errorMessage.setVisibility(GONE);
            progress.setVisibility(VISIBLE);
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            progress.setVisibility(GONE);
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.cancel();
            showError(R.string.sign_in_invalid_certificate);
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest resource, WebResourceError error) {
            if (resource.isForMainFrame() && errorMessage.getVisibility() != VISIBLE) {
                showError(R.string.sign_in_load_failed);
            }
        }

        @Override
        public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
            if (!browserClosed) {
                browserClosed = true;
                frame.removeView(browser);
                browser.destroy();
                cancel();
            }
            return true;
        }
    }
}
