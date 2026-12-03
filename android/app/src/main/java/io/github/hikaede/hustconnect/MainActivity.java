// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.hikaede.hustconnect;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;

import mobile.Client;
import mobile.Mobile;
import mobile.LoginRequest;

public final class MainActivity extends Activity {
    private static final int REQUEST_VPN = 2;

    private final Handler main = new Handler(Looper.getMainLooper());
    private ConnectionService service;
    private boolean bound;
    private boolean visible;
    private FrameLayout root;
    private ScrollView home;
    private LoginPage login;
    private CampusPage campus;
    private TextView status;
    private TextView detail;
    private Button connect;
    private Button browse;
    private Button check;
    private Button forget;
    private boolean checking;
    private boolean requestingVPN;
    private String permissionMessage = "";
    private Object backCallback;

    private final ServiceConnection serviceConnection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((ConnectionService.LocalBinder) binder).service();
            render();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            render();
        }
    };

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        requestingVPN = state != null && state.getBoolean("requestingVPN");
        root = new FrameLayout(this);
        root.setFitsSystemWindows(true);

        home = new ScrollView(this);
        home.setFillViewport(true);
        LinearLayout controls = new LinearLayout(this);
        controls.setOrientation(LinearLayout.VERTICAL);
        int padding = dp(24);
        controls.setPadding(padding, padding, padding, padding);

        LinearLayout title = new LinearLayout(this);
        title.setGravity(android.view.Gravity.CENTER_VERTICAL);
        ImageView mark = new ImageView(this);
        mark.setImageResource(R.drawable.ic_brand);
        title.addView(mark, new LinearLayout.LayoutParams(dp(44), dp(44)));
        TextView name = new TextView(this);
        name.setText("HUST Connect");
        name.setTextSize(26);
        title.addView(name);
        controls.addView(title);

        status = new TextView(this);
        status.setTextSize(20);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        detail = new TextView(this);
        detail.setTextSize(15);
        connect = button("Connect", this::toggleConnection);
        browse = button("Campus browser", this::openCampus);
        check = button("Check campus access", this::checkCampus);
        forget = button("Forget session", () -> new AlertDialog.Builder(this)
                .setMessage("Clear the saved HUST session on this phone?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Clear session", (dialog, which) -> {
                    if (service != null) {
                        service.forget();
                        render();
                    }
                }).show());

        controls.addView(status);
        controls.addView(detail);
        controls.addView(connect);
        controls.addView(browse);
        controls.addView(check);
        controls.addView(forget);
        home.addView(controls);
        addPage(home);
        setContentView(root);
        bound = bindService(new Intent(this, ConnectionService.class), serviceConnection, BIND_AUTO_CREATE);
        render();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private Button button(String title, Runnable action) {
        Button button = new Button(this);
        button.setText(title);
        button.setOnClickListener(view -> action.run());
        return button;
    }

    private void addPage(View page) {
        root.addView(page, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
    }

    @Override
    protected void onStart() {
        super.onStart();
        visible = true;
        main.post(refresh);
    }

    @Override
    protected void onStop() {
        visible = false;
        main.removeCallbacks(refresh);
        closeLogin();
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        closeCampus();
        closeLogin();
        updateBackCallback();
        if (bound) {
            unbindService(serviceConnection);
        }
        super.onDestroy();
    }

    @Override
    @SuppressLint("GestureBackNavigation") // Fallback for devices before the platform dispatcher.
    public void onBackPressed() {
        if (!handleBack()) {
            super.onBackPressed();
        }
    }

    private boolean handleBack() {
        if (login != null) {
            login.cancel();
            return true;
        }
        if (campus != null) {
            if (!campus.goBack()) {
                closeCampus();
            }
            return true;
        }
        return false;
    }

    private void updateBackCallback() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        boolean active = login != null || campus != null;
        if (active && backCallback == null) {
            OnBackInvokedCallback callback = this::handleBack;
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
            backCallback = callback;
        } else if (!active && backCallback != null) {
            getOnBackInvokedDispatcher().unregisterOnBackInvokedCallback((OnBackInvokedCallback) backCallback);
            backCallback = null;
        }
    }

    private final Runnable refresh = new Runnable() {
        @Override
        public void run() {
            render();
            if (visible) {
                main.postDelayed(this, 500);
            }
        }
    };

    private void toggleConnection() {
        if (service == null) {
            return;
        }
        if (service.wantsConnection()) {
            service.disconnect();
            render();
        } else if (!requestingVPN && !service.busy() && service.status().equals("disconnected")) {
            permissionMessage = "";
            Intent consent = VpnService.prepare(this);
            if (consent == null) {
                startVPN();
            } else {
                requestingVPN = true;
                startActivityForResult(consent, REQUEST_VPN);
                render();
            }
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putBoolean("requestingVPN", requestingVPN);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQUEST_VPN) {
            requestingVPN = false;
            if (result == RESULT_OK) {
                startVPN();
            } else {
                permissionMessage = "VPN permission was declined.";
                render();
            }
        }
    }

    private void startVPN() {
        connect.setEnabled(false);
        startForegroundService(new Intent(this, ConnectionService.class).setAction(ConnectionService.CONNECT));
        requestNotifications();
    }

    private void requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                && !getPreferences(MODE_PRIVATE).getBoolean("notificationAsked", false)) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("notificationAsked", true).apply();
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1);
        }
    }

    private boolean connected() {
        return service != null && service.isConnected();
    }

    private void openCampus() {
        if (!connected() || login != null || campus != null) {
            return;
        }
        campus = new CampusPage(this, this::connected, this::closeCampus);
        home.setVisibility(View.GONE);
        addPage(campus);
        campus.open();
        render();
    }

    private void closeCampus() {
        if (campus != null) {
            campus.close();
            root.removeView(campus);
            campus = null;
            if (login == null) {
                home.setVisibility(View.VISIBLE);
            }
            updateBackCallback();
        }
    }

    private void checkCampus() {
        if (!connected() || checking) {
            return;
        }
        checking = true;
        render();
        new Thread(() -> {
            String result = "GCXL HTTP: " + probe("http://gcxl.hust.edu.cn/")
                    + "\nCRS HTTPS: " + probe(Mobile.campusURL())
                    + "\nBaidu HTTPS: " + probe("https://www.baidu.com/");
            runOnUiThread(() -> {
                checking = false;
                if (!isDestroyed()) {
                    render();
                    if (visible) {
                        new AlertDialog.Builder(this)
                                .setTitle("Campus access check")
                                .setMessage(result)
                                .setPositiveButton("Close", null)
                                .show();
                    }
                }
            });
        }, "Campus access check").start();
    }

    private static String probe(String target) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(target).openConnection(Proxy.NO_PROXY);
            connection.setConnectTimeout(4000);
            connection.setReadTimeout(4000);
            connection.setInstanceFollowRedirects(false);
            return "HTTP " + connection.getResponseCode();
        } catch (IOException failure) {
            return "request failed";
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private void render() {
        Client client = service == null ? null : service.client();
        String state = service == null ? "" : service.status();
        boolean connected = state.equals("connected");
        boolean disconnected = state.equals("disconnected");
        if (campus != null && (!connected || campus.isClosed())) {
            closeCampus();
        }

        LoginRequest request = visible && state.equals("connecting") ? client.pendingLogin() : null;
        if (login != null && (request == null || request.attemptID() != login.attemptID())) {
            closeLogin();
        }
        if (request != null && login == null) {
            login = new LoginPage(this, client, request, this::render);
            home.setVisibility(View.GONE);
            addPage(login);
        }
        updateBackCallback();

        String heading = switch (state) {
            case "connected" -> "Connected";
            case "connecting" -> "Connecting…";
            case "disconnecting" -> "Disconnecting…";
            case "disconnected" -> "Disconnected";
            case "waiting-network" -> "Waiting for network…";
            case "reconnecting" -> "Reconnecting…";
            default -> "Starting…";
        };
        if (!heading.contentEquals(status.getText())) {
            status.setText(heading);
        }
        String actionMessage = service == null ? "" : service.message();
        if (actionMessage.isEmpty() && disconnected) {
            actionMessage = permissionMessage.isEmpty() ? errorText(client.lastError()) : permissionMessage;
        }
        detail.setText(actionMessage);
        boolean wanted = service != null && service.wantsConnection();
        connect.setText(wanted || state.equals("disconnecting") ? "Disconnect" : "Connect");
        connect.setEnabled(service != null && !requestingVPN && (wanted || (disconnected && !service.busy())));
        browse.setEnabled(connected && campus == null);
        check.setText(checking ? "Checking campus access…" : "Check campus access");
        check.setEnabled(connected && !checking);
        forget.setEnabled(service != null && !service.busy() && disconnected);
    }

    private void closeLogin() {
        if (login != null) {
            root.removeView(login);
            login.close();
            login = null;
            if (campus == null) {
                home.setVisibility(View.VISIBLE);
            }
            updateBackCallback();
        }
    }

    private static String errorText(String code) {
        return switch (code) {
            case "" -> "";
            case "login-canceled" -> "Sign-in canceled.";
            case "login-timeout" -> "Sign-in timed out. Connect to try again.";
            case "login-origin" -> "The gateway returned an unsupported sign-in address.";
            case "login-response" -> "HUST did not return a valid authorization response.";
            case "session-expired" -> "The HUST session expired. Connect to sign in again.";
            case "vpn-interface" -> "Could not establish the Android VPN interface.";
            case "vpn-underlay" -> "Could not use the underlying network.";
            case "gateway-certificate" -> "Could not verify the gateway certificate.";
            case "gateway" -> "Could not contact the HUST gateway.";
            case "sign-in" -> "The HUST gateway could not complete sign-in.";
            case "resources" -> "The gateway could not load campus access rules.";
            case "tunnel" -> "The gateway could not establish a campus connection.";
            default -> "The connection ended with an error.";
        };
    }
}
