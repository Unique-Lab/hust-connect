// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import mobile.Client;
import mobile.LoginRequest;
import mobile.Mobile;

public final class MainActivity extends Activity {
    private static final int REQUEST_VPN = 2;

    private final Handler main = new Handler(Looper.getMainLooper());
    private ConnectionService service;
    private boolean bound;
    private boolean visible;
    private FrameLayout root;
    private ScrollView home;
    private LoginPage login;
    private AlertDialog settingsDialog;
    private AlertDialog logsDialog;
    private ScrollView logScroll;
    private TextView logOutput;
    private Button clearSession;
    private TextView sessionHint;
    private TextView status;
    private TextView detail;
    private TextView session;
    private ImageButton power;
    private Button connect;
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

        home = (ScrollView) getLayoutInflater().inflate(R.layout.connection_home, root, false);
        status = home.findViewById(R.id.connection_status);
        detail = home.findViewById(R.id.connection_detail);
        power = home.findViewById(R.id.power);
        connect = home.findViewById(R.id.connect);
        power.setOnClickListener(view -> toggleConnection());
        connect.setOnClickListener(view -> toggleConnection());
        home.findViewById(R.id.logs).setOnClickListener(view -> showLogs());
        home.findViewById(R.id.settings).setOnClickListener(view -> showSettings());

        LinearLayout content = home.findViewById(R.id.home_content);
        home.addOnLayoutChangeListener((view, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            int width = Math.min(right - left, dp(460));
            if (width > 0 && content.getLayoutParams().width != width) {
                content.getLayoutParams().width = width;
                content.requestLayout();
            }
        });
        LinearLayout summary = home.findViewById(R.id.connection_summary);
        divider(summary);
        summaryRow(summary, R.drawable.ic_gateway, "Gateway", Mobile.gatewayHost());
        summaryRow(summary, R.drawable.ic_routing, "Routing", "Campus resources");
        summaryRow(summary, R.drawable.ic_network, "Network mode", "TUN");
        session = summaryRow(summary, R.drawable.ic_session, "Session", "");
        divider(summary);
        addPage(home);
        setContentView(root);
        bound = bindService(new Intent(this, ConnectionService.class), serviceConnection, BIND_AUTO_CREATE);
        render();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void divider(LinearLayout parent) {
        View line = new View(this);
        line.setBackgroundColor(getColor(R.color.vpn_border));
        parent.addView(line, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
    }

    private TextView summaryRow(LinearLayout parent, int icon, String label, String value) {
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(40));
        row.setPadding(dp(4), dp(5), dp(4), dp(5));
        parent.addView(row);

        ImageView image = new ImageView(this);
        image.setImageResource(icon);
        image.setImageTintList(ColorStateList.valueOf(getColor(R.color.vpn_muted)));
        image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        row.addView(image, new LinearLayout.LayoutParams(dp(18), dp(18)));

        TextView key = new TextView(this);
        key.setText(label);
        key.setTextSize(13);
        key.setTextColor(getColor(R.color.vpn_muted));
        LinearLayout.LayoutParams keyWidth = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 2);
        keyWidth.setMarginStart(dp(9));
        row.addView(key, keyWidth);

        TextView text = new TextView(this);
        text.setGravity(Gravity.END);
        text.setText(value);
        text.setTextSize(13);
        text.setTextColor(getColor(R.color.vpn_text));
        row.addView(text, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 3));
        return text;
    }

    private void showSettings() {
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.settings)
                .setView(R.layout.connection_settings)
                .setPositiveButton(R.string.close, null)
                .create();
        settingsDialog = dialog;
        dialog.setOnDismissListener(window -> {
            settingsDialog = null;
            clearSession = null;
            sessionHint = null;
        });
        dialog.show();
        dialog.findViewById(R.id.system_vpn_settings).setOnClickListener(view ->
                openSystemSettings(new Intent(Settings.ACTION_VPN_SETTINGS)));
        dialog.findViewById(R.id.notification_settings).setOnClickListener(view ->
                openSystemSettings(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName())));
        clearSession = dialog.findViewById(R.id.clear_session);
        sessionHint = dialog.findViewById(R.id.clear_session_hint);
        clearSession.setOnClickListener(view -> confirmClearSession());

        LinearLayout summary = dialog.findViewById(R.id.settings_summary);
        summaryRow(summary, R.drawable.ic_network, "Network mode", "TUN");
        summaryRow(summary, R.drawable.ic_session, "Sign-in", "HUST unified sign-in");
        divider(summary);
        render();
    }

    private void showLogs() {
        FrameLayout panel = new FrameLayout(this);
        int pad = dp(16);
        panel.setPadding(pad, 0, pad, 0);
        logScroll = new ScrollView(this);
        logScroll.setBackgroundColor(getColor(R.color.vpn_surface));
        panel.addView(logScroll, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(200)));

        logOutput = new TextView(this);
        logOutput.setPadding(pad, pad, pad, pad);
        logOutput.setTextColor(getColor(R.color.vpn_text));
        logOutput.setTextSize(13);
        logOutput.setTypeface(Typeface.MONOSPACE);
        logOutput.setTextIsSelectable(true);
        logScroll.addView(logOutput);

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(R.string.logs)
                .setView(panel)
                .setNeutralButton(R.string.copy_logs, null)
                .setPositiveButton(R.string.close, null)
                .create();
        logsDialog = dialog;
        dialog.setOnDismissListener(window -> {
            logsDialog = null;
            logOutput = null;
            logScroll = null;
        });
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(view -> {
            String log = connectionLog();
            if (!log.isEmpty()) {
                getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("HUST Connect logs", log));
            }
        });
        renderLogs();
    }

    private String connectionLog() {
        return service == null ? "" : service.connectionLog();
    }

    private void renderLogs() {
        if (logsDialog == null) {
            return;
        }
        String log = connectionLog();
        String display = log.isEmpty() ? getString(R.string.no_logs) : log;
        if (display.contentEquals(logOutput.getText())) {
            return;
        }
        boolean atBottom = !logScroll.canScrollVertically(1);
        logOutput.setText(display);
        logsDialog.getButton(AlertDialog.BUTTON_NEUTRAL).setEnabled(!log.isEmpty());
        if (atBottom) {
            ScrollView scroll = logScroll;
            scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private void openSystemSettings(Intent intent) {
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException ignored) {
            new AlertDialog.Builder(this).setMessage("This setting is unavailable on this device.")
                    .setPositiveButton("OK", null).show();
        }
    }

    private void confirmClearSession() {
        new AlertDialog.Builder(this)
                .setMessage("Clear the saved HUST session on this phone?")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Clear session", (dialog, button) -> {
                    if (service != null) {
                        service.forget();
                        closeDialogs();
                        render();
                    }
                }).show();
    }

    private void closeDialogs() {
        if (settingsDialog != null) {
            settingsDialog.dismiss();
        }
        if (logsDialog != null) {
            logsDialog.dismiss();
        }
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
        // Keep the CAS page alive while the user scans its QR code in another app.
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        closeDialogs();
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
        return false;
    }

    private void updateBackCallback() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        boolean active = login != null;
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
        } else if (!requestingVPN && !service.busy() && service.view().status().equals("disconnected")) {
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
        power.setEnabled(false);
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

    private void render() {
        Client client = service == null ? null : service.client();
        ConnectionService.View view = service == null ? null : service.view();
        String state = view == null ? "" : view.status();
        boolean connected = state.equals("connected");
        boolean disconnected = state.equals("disconnected");

        LoginRequest request = view == null ? null : view.login();
        if (login != null && (request == null || request.attemptID() != login.attemptID())) {
            closeLogin();
        }
        if (visible && request != null && login == null) {
            closeDialogs();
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
        boolean connectionError = actionMessage.isEmpty() && disconnected;
        if (connectionError) {
            actionMessage = permissionMessage.isEmpty() ? view.error() : permissionMessage;
        }
        if (!actionMessage.contentEquals(detail.getText())) {
            detail.setText(actionMessage);
        }
        detail.setTextColor(getColor(connectionError ? R.color.vpn_error : R.color.vpn_muted));
        detail.setVisibility(actionMessage.isEmpty() ? View.GONE : View.VISIBLE);

        boolean wanted = service != null && service.wantsConnection();
        String action = switch (state) {
            case "connected" -> "Disconnect";
            case "disconnecting" -> "Disconnecting…";
            default -> wanted ? "Cancel" : getString(R.string.connect);
        };
        boolean enabled = service != null && !requestingVPN && !state.equals("disconnecting")
                && (wanted || (disconnected && !service.busy()));
        if (!action.contentEquals(connect.getText())) {
            connect.setText(action);
            power.setContentDescription(action);
        }
        connect.setEnabled(enabled);
        connect.setActivated(wanted);
        power.setEnabled(enabled);
        int accent = getColor(connected ? R.color.vpn_success : R.color.vpn_idle);
        power.setImageTintList(ColorStateList.valueOf(accent));
        status.setTextColor(connected ? accent : getColor(R.color.vpn_text));
        if (clearSession != null) {
            boolean canClear = service != null && disconnected && !service.busy();
            clearSession.setEnabled(canClear);
            sessionHint.setVisibility(canClear ? View.GONE : View.VISIBLE);
        }

        renderLogs();

        String sessionText = switch (state) {
            case "connected" -> "Campus traffic routed through TUN";
            case "connecting" -> "Signing in or preparing TUN";
            case "disconnecting" -> "Stopping session";
            case "reconnecting", "waiting-network" -> "Waiting to reconnect";
            default -> "Not connected";
        };
        if (!sessionText.contentEquals(session.getText())) {
            session.setText(sessionText);
        }
    }

    private void closeLogin() {
        if (login != null) {
            root.removeView(login);
            login.close();
            login = null;
            home.setVisibility(View.VISIBLE);
            updateBackCallback();
        }
    }
}
