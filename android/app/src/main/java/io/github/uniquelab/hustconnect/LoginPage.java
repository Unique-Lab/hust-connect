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
import android.widget.Button;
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
    private final WebView browser;
    private final TextView heading;
    private boolean browserClosed;

    LoginPage(Context context, Client client, LoginRequest request, Runnable update) {
        super(context);
        this.client = client;
        this.request = request;
        this.update = update;
        setOrientation(VERTICAL);

        heading = new TextView(context);
        heading.setText(R.string.sign_in_heading);
        heading.setTextSize(16);
        heading.setTextColor(context.getColor(R.color.vpn_text));
        heading.setBackgroundColor(context.getColor(R.color.vpn_surface));
        int padding = Math.round(12 * getResources().getDisplayMetrics().density);
        heading.setPadding(padding, padding, padding, padding);
        addView(heading);
        Button cancel = new Button(context, null, 0, R.style.VPNTextButton);
        cancel.setText(R.string.sign_in_cancel);
        cancel.setOnClickListener(view -> cancel());
        addView(cancel);

        WebView.setWebContentsDebuggingEnabled(false);
        browser = new WebView(context);
        browser.setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        CookieManager.getInstance().setAcceptThirdPartyCookies(browser, false);
        WebSettings settings = browser.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        browser.setWebViewClient(new LoginWebViewClient());
        addView(browser, new LayoutParams(LayoutParams.MATCH_PARENT, 0, 1f));
        browser.loadUrl(request.loginURL());
    }

    long attemptID() { return request.attemptID(); }

    void cancel() {
        client.cancelLogin(attemptID());
        update.run();
    }

    void close() {
        if (!browserClosed) {
            browserClosed = true;
            browser.stopLoading();
            removeView(browser);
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
                heading.setText(R.string.sign_in_unsupported_address);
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
                heading.setText(R.string.sign_in_unsupported_address);
            }
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.cancel();
            heading.setText(R.string.sign_in_invalid_certificate);
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest resource, WebResourceError error) {
            if (resource.isForMainFrame()) {
                heading.setText(R.string.sign_in_load_failed);
            }
        }

        @Override
        public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
            browserClosed = true;
            removeView(browser);
            browser.destroy();
            cancel();
            return true;
        }
    }
}
