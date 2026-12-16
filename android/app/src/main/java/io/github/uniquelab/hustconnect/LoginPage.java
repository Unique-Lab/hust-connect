// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Build;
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
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayInputStream;
import java.util.Collections;

import mobile.Client;
import mobile.LoginRequest;
import mobile.Mobile;

final class LoginPage extends LinearLayout {
    private final ConnectionService service;
    private final Client client;
    private final LoginRequest request;
    private final Runnable update;
    private final ViewGroup frame;
    private final WebView browser;
    private final TextView errorMessage;
    private final View progress;
    private final View refresh;
    private final TextView heading;
    private boolean browserClosed;
    private String qrState = "";
    private boolean switching;

    LoginPage(Context context, ConnectionService service, LoginRequest request, Runnable update) {
        super(context);
        this.service = service;
        client = service.client();
        this.request = request;
        this.update = update;
        setOrientation(VERTICAL);

        inflate(context, R.layout.login_page, this);
        findViewById(R.id.login_close).setOnClickListener(view -> cancel());
        errorMessage = findViewById(R.id.login_error);
        progress = findViewById(R.id.login_progress);
        frame = findViewById(R.id.login_frame);
        frame.setClipToOutline(true);
        refresh = findViewById(R.id.login_refresh);
        heading = findViewById(R.id.login_heading);
        if (!request.qrState().isEmpty()) {
            browser = null;
            frame.setBackground(null);
            findViewById(R.id.switch_login).setVisibility(GONE);
            findViewById(R.id.qr_panel).setVisibility(VISIBLE);
            findViewById(R.id.open_web).setOnClickListener(v -> selectLogin(false));
            refresh.setContentDescription(context.getString(R.string.qr_refresh));
            refresh.setOnClickListener(v -> selectLogin(true));
            updateQR(request);
            return;
        }
        findViewById(R.id.switch_login).setOnClickListener(v -> selectLogin(true));
        WebView.setWebContentsDebuggingEnabled(false);
        browser = new WebView(context);
        frame.addView(browser, 0, new ViewGroup.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.MATCH_PARENT));
        browser.setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        CookieManager.getInstance().setAcceptThirdPartyCookies(browser, false);
        WebSettings settings = browser.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        heading.setText(R.string.sign_in_loading);
        setLoading(true);
        refresh.setOnClickListener(view -> {
            if (browserClosed || !refresh.isEnabled()) return;
            heading.setText(R.string.refreshing);
            setLoading(true);
            if (errorMessage.getVisibility() == VISIBLE) {
                browser.loadUrl(request.loginURL());
            } else {
                browser.reload();
            }
        });
        browser.setWebViewClient(new LoginWebViewClient());
        browser.loadUrl(request.loginURL());
    }

    private void selectLogin(boolean qr) {
        if (switching || !client.selectLogin(attemptID(), qr)) return;
        switching = true;
        findViewById(R.id.switch_login).setEnabled(false);
        findViewById(R.id.qr_panel).setVisibility(GONE);
        heading.setText(qr && browser == null ? R.string.refreshing : R.string.sign_in_loading);
        setLoading(true);
    }

    void updateQR(LoginRequest current) {
        if (browser != null || switching || qrState.equals(current.qrState())) return;
        qrState = current.qrState();
        boolean loading = qrState.equals("loading");
        refresh.setEnabled(!loading);
        refresh.setAlpha(loading ? 0.45f : 1f);
        progress.setVisibility(GONE);
        heading.setText(R.string.qr_title);
        ImageView image = findViewById(R.id.qr_image);
        byte[] data = current.codePNG();
        Bitmap code = data == null ? null : BitmapFactory.decodeByteArray(data, 0, data.length);
        image.setImageBitmap(code);
        if (image.getDrawable() != null) image.getDrawable().setFilterBitmap(false);
        boolean failed = !loading && code == null;
        findViewById(R.id.qr_spinner).setVisibility(loading ? VISIBLE : GONE);
        findViewById(R.id.qr_card).setVisibility(failed ? GONE : VISIBLE);
        TextView hint = findViewById(R.id.qr_hint);
        hint.setText(loading ? R.string.qr_loading : failed ? R.string.qr_failed
                : Build.VERSION.SDK_INT >= 29 ? R.string.qr_hint : R.string.qr_legacy);
        Button action = findViewById(R.id.open_wecom);
        action.setText(failed ? R.string.qr_refresh : R.string.qr_wecom);
        action.setEnabled(!loading);
        action.setAlpha(loading ? 0.45f : 1f);
        action.setOnClickListener(v -> {
            if (failed) selectLogin(true);
            else openWeCom();
        });
        findViewById(R.id.open_web).setEnabled(true);
    }

    private void openWeCom() {
        String app = "com.tencent.wework";
        Context context = getContext();
        Intent launcher = context.getPackageManager().getLaunchIntentForPackage(app);
        if (launcher == null) {
            Toast.makeText(context, R.string.qr_unavailable, Toast.LENGTH_LONG).show();
            return;
        }
        // Only open the scanner. The login URL stays out of the intent.
        Intent scanner = new Intent(Intent.ACTION_VIEW,
                Uri.parse("wxwork://platformId=wechat&wwact=qrcode")).setPackage(app);
        if (Build.VERSION.SDK_INT < 29) {
            launch(scanner, launcher);
            return;
        }
        setSaving(true);
        service.saveLoginImage(attemptID(), saved -> {
            if (!switching && "ready".equals(qrState)) setSaving(false);
            if (!isAttachedToWindow() || !hasWindowFocus() || switching || !"ready".equals(qrState)) {
                service.clearLoginImage(attemptID());
                return;
            }
            if (saved) launch(scanner, launcher);
            else Toast.makeText(context, R.string.qr_save_failed, Toast.LENGTH_LONG).show();
        });
    }

    private void setSaving(boolean saving) {
        Button action = findViewById(R.id.open_wecom);
        action.setEnabled(!saving);
        action.setText(saving ? R.string.qr_saving : R.string.qr_wecom);
        action.setAlpha(saving ? 0.6f : 1f);
        refresh.setEnabled(!saving);
        refresh.setAlpha(saving ? 0.45f : 1f);
        findViewById(R.id.open_web).setEnabled(!saving);
    }

    private void launch(Intent scanner, Intent launcher) {
        Context context = getContext();
        try {
            context.startActivity(scanner);
            return;
        } catch (ActivityNotFoundException | SecurityException ignored) {
            // Some versions only support opening the app home screen.
        }
        try {
            context.startActivity(launcher);
            Toast.makeText(context, R.string.qr_manual_scan, Toast.LENGTH_LONG).show();
        } catch (ActivityNotFoundException | SecurityException ignored) {
            service.clearLoginImage(attemptID());
            Toast.makeText(context, R.string.qr_unavailable, Toast.LENGTH_LONG).show();
        }
    }

    long attemptID() { return request.attemptID(); }

    void cancel() {
        client.cancelLogin(attemptID());
        update.run();
    }

    private void setLoading(boolean busy) {
        refresh.setEnabled(!busy);
        refresh.setAlpha(busy ? 0.45f : 1f);
        progress.setVisibility(busy ? VISIBLE : GONE);
        if (!busy) heading.setText(R.string.sign_in_heading);
    }

    private void showError(int message) {
        if (browserClosed) return;
        setLoading(false);
        errorMessage.setText(message);
        errorMessage.setVisibility(VISIBLE);
    }

    void close() {
        if (browser != null && !browserClosed) {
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
            setLoading(true);
        }

        @Override
        public void onPageFinished(WebView view, String url) {
            setLoading(false);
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
