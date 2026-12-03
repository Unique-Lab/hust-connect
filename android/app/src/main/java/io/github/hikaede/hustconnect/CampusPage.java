// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.hikaede.hustconnect;

import android.content.Context;
import android.graphics.Bitmap;
import android.net.Uri;
import android.net.http.SslError;
import android.security.NetworkSecurityPolicy;
import android.text.InputType;
import android.view.KeyEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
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
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import java.io.ByteArrayInputStream;
import java.util.Collections;
import java.util.function.BooleanSupplier;

import mobile.Mobile;

final class CampusPage extends LinearLayout {
    private final BooleanSupplier connected;
    private final Runnable exit;
    private final EditText address;
    private final TextView message;
    private final Button go;
    private final Button previous;
    private final Button next;
    private final Button reload;
    private final Button campusHome;
    private WebView browser;
    private boolean closed;

    CampusPage(Context context, BooleanSupplier connected, Runnable exit) {
        super(context);
        this.connected = connected;
        this.exit = exit;
        setOrientation(VERTICAL);

        LinearLayout entry = new LinearLayout(context);
        address = new EditText(context);
        address.setHint("Website address");
        address.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        address.setSingleLine(true);
        address.setImeOptions(EditorInfo.IME_ACTION_GO);
        address.setOnEditorActionListener((view, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_GO
                    || (event != null && event.getAction() == KeyEvent.ACTION_DOWN
                    && event.getKeyCode() == KeyEvent.KEYCODE_ENTER)) {
                navigate(address.getText().toString());
                return true;
            }
            return false;
        });
        entry.addView(address, new LayoutParams(0, LayoutParams.WRAP_CONTENT, 1f));
        go = button(entry, "Go", () -> navigate(address.getText().toString()));
        addView(entry);

        LinearLayout tools = new LinearLayout(context);
        previous = button(tools, "←", () -> { if (canLoad() && browser != null) browser.goBack(); });
        previous.setContentDescription("Previous page");
        next = button(tools, "→", () -> { if (canLoad() && browser != null) browser.goForward(); });
        next.setContentDescription("Next page");
        reload = button(tools, "↻", () -> { if (canLoad() && browser != null) browser.reload(); });
        reload.setContentDescription("Reload page");
        campusHome = button(tools, "Campus", () -> navigate(Mobile.campusURL()));
        button(tools, "Close", exit);
        addView(tools);

        message = new TextView(context);
        message.setText("Configuring campus proxy…");
        addView(message);
        updateButtons();
    }

    private Button button(LinearLayout row, String label, Runnable action) {
        Button button = new Button(getContext());
        button.setText(label);
        button.setMinWidth(0);
        button.setMinimumWidth(0);
        button.setOnClickListener(view -> action.run());
        row.addView(button);
        return button;
    }

    boolean canLoad() { return !closed && connected.getAsBoolean(); }
    boolean isClosed() { return closed; }

    void proxyReady() {
        if (!canLoad()) {
            exit.run();
            return;
        }
        WebView.setWebContentsDebuggingEnabled(false);
        browser = new WebView(getContext());
        if (WebViewFeature.isFeatureSupported(WebViewFeature.MULTI_PROFILE)) {
            WebViewCompat.setProfile(browser, "campus");
            if (WebViewFeature.isFeatureSupported(WebViewFeature.SERVICE_WORKER_BLOCK_NETWORK_LOADS)) {
                WebViewCompat.getProfile(browser).getServiceWorkerController()
                        .getServiceWorkerWebSettings().setBlockNetworkLoads(true);
            }
            WebViewCompat.getProfile(browser).getCookieManager().setAcceptThirdPartyCookies(browser, false);
        } else {
            CookieManager.getInstance().setAcceptThirdPartyCookies(browser, false);
        }
        browser.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        WebSettings settings = browser.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        browser.setWebViewClient(new BrowserClient());
        addView(browser, new LayoutParams(LayoutParams.MATCH_PARENT, 0, 1f));
        navigate(Mobile.campusURL());
    }

    private void navigate(String text) {
        if (!canLoad() || browser == null) {
            return;
        }
        String url = text.trim();
        if (!url.contains("://")) {
            url = "https://" + url;
        }
        if (!allowed(Uri.parse(url))) {
            message.setText("Enter an HTTPS website, or an allowed campus HTTP address.");
            return;
        }
        getContext().getSystemService(InputMethodManager.class)
                .hideSoftInputFromWindow(address.getWindowToken(), 0);
        address.clearFocus();
        browser.loadUrl(url);
    }

    private static boolean allowed(Uri url) {
        String host = url.getHost();
        if (host == null || host.isEmpty() || url.getUserInfo() != null) {
            return false;
        }
        return "https".equalsIgnoreCase(url.getScheme())
                || ("http".equalsIgnoreCase(url.getScheme())
                && NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted(host));
    }

    private void updateButtons() {
        boolean active = canLoad() && browser != null;
        address.setEnabled(active);
        go.setEnabled(active);
        reload.setEnabled(active);
        campusHome.setEnabled(active);
        previous.setEnabled(active && browser.canGoBack());
        next.setEnabled(active && browser.canGoForward());
    }

    boolean goBack() {
        if (canLoad() && browser != null && browser.canGoBack()) {
            browser.goBack();
            return true;
        }
        return false;
    }

    void close() {
        closed = true;
        if (browser != null) {
            browser.stopLoading();
            removeView(browser);
            browser.destroy();
            browser = null;
        }
    }

    private final class BrowserClient extends WebViewClient {
        @Override
        public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return !canLoad() || !allowed(request.getUrl());
        }

        @Override
        public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            if (allowed(request.getUrl())) {
                return null;
            }
            return new WebResourceResponse("text/plain", "UTF-8", 403, "Blocked",
                    Collections.emptyMap(), new ByteArrayInputStream(new byte[0]));
        }

        @Override
        public void onPageStarted(WebView view, String url, Bitmap favicon) {
            if (!canLoad() || !allowed(Uri.parse(url))) {
                view.stopLoading();
                message.setText("Navigation was blocked.");
                return;
            }
            if (!address.hasFocus()) {
                address.setText(url);
            }
            message.setText("Loading…");
            updateButtons();
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            if ("Loading…".contentEquals(message.getText())) {
                message.setText("");
            }
            updateButtons();
        }

        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            handler.cancel();
            message.setText("This website's certificate could not be verified.");
        }

        @Override
        public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (request.isForMainFrame()) {
                message.setText("Could not load this website through the campus proxy.");
            }
        }

        @Override
        public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
            exit.run();
            return true;
        }
    }
}
