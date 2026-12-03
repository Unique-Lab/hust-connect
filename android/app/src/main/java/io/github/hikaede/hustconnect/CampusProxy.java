// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.hikaede.hustconnect;

import android.os.Handler;
import android.os.Looper;

import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewFeature;

// AndroidX overrides the proxy for every WebView in this process.
final class CampusProxy {
    static final CampusProxy INSTANCE = new CampusProxy();
    private enum Phase { CLEAR, APPLYING, ACTIVE, CLEARING, FAILED }

    private final Handler main = new Handler(Looper.getMainLooper());
    private Phase phase = Phase.CLEAR;
    private CampusPage owner;
    private String error = "";
    private Boolean available;

    boolean isClear() { return phase == Phase.CLEAR; }
    String status() { return phase.name(); }
    String error() { return error; }
    boolean supported() {
        if (available == null) {
            available = WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE);
        }
        return available;
    }

    boolean open(CampusPage page, String httpAddress) {
        if (!isClear() || !supported() || httpAddress.isEmpty()) {
            return false;
        }
        error = "";
        owner = page;
        phase = Phase.APPLYING;
        try {
            ProxyConfig config = new ProxyConfig.Builder()
                    .addProxyRule("http://" + httpAddress)
                    .removeImplicitRules()
                    .build();
            ProxyController.getInstance().setProxyOverride(config, main::post, () -> {
                phase = Phase.ACTIVE;
                if (owner == page && page.canLoad()) {
                    try {
                        page.proxyReady();
                    } catch (RuntimeException failure) {
                        error = "Could not start the campus browser.";
                        close();
                    }
                } else {
                    close();
                }
            });
            return true;
        } catch (RuntimeException failure) {
            error = "Could not configure the campus browser proxy.";
            closeView();
            clear();
            return false;
        }
    }

    void close(CampusPage page) {
        if (owner == page) {
            close();
        }
    }

    void close() {
        closeView();
        if (phase == Phase.ACTIVE) {
            clear();
        }
        // An in-flight apply calls close again once it has taken effect.
    }

    private void closeView() {
        CampusPage page = owner;
        owner = null;
        if (page != null) {
            page.close();
        }
    }

    private void clear() {
        phase = Phase.CLEARING;
        try {
            ProxyController.getInstance().clearProxyOverride(main::post, () -> phase = Phase.CLEAR);
        } catch (RuntimeException failure) {
            phase = Phase.FAILED;
            error = "Could not reset the browser proxy. Restart HUST Connect.";
        }
    }

}
