// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.view.Window;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.text.format.DateUtils;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import java.time.format.DateTimeFormatter;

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
    private Dialog settingsDialog;
    private Dialog logsDialog;
    private ScrollView logScroll;
    private ConnectionService.LogEvent lastEvent;
    private Button clearSession;
    private TextView sessionHint;
    private TextView status;
    private TextView detail;
    private View power;
    private ImageView thumb;
    private int thumbPosition;
    private String issue = "";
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

    private static final DateTimeFormatter LOG_TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        int mode = base.getSharedPreferences("display", MODE_PRIVATE).getInt("appearance", 0);
        if (mode != 0) {
            Configuration override = new Configuration();
            override.uiMode = mode == 1 ? Configuration.UI_MODE_NIGHT_NO : Configuration.UI_MODE_NIGHT_YES;
            applyOverrideConfiguration(override);
        }
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        requestingVPN = state != null && state.getBoolean("requestingVPN");
        root = new FrameLayout(this);
        root.setFitsSystemWindows(true);
        root.setBackgroundResource(R.drawable.shell);

        home = (ScrollView) getLayoutInflater().inflate(R.layout.connection_home, root, false);
        status = home.findViewById(R.id.connection_status);
        detail = home.findViewById(R.id.connection_detail);
        power = home.findViewById(R.id.power);
        thumb = home.findViewById(R.id.thumb);
        power.addOnLayoutChangeListener((v, l, t, r, b, oldL, oldT, oldR, oldB) -> {
            if (r - l != oldR - oldL) {
                positionThumb(false);
            }
        });
        power.setOnClickListener(view -> toggleConnection());
        detail.setOnClickListener(view -> {
            if (!issue.isEmpty()) {
                new AlertDialog.Builder(this).setMessage(issue).setPositiveButton(R.string.close, null).show();
            }
        });
        home.findViewById(R.id.network_mode).setOnClickListener(view ->
                openSystemSettings(new Intent(Settings.ACTION_VPN_SETTINGS)));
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
        addPage(home);
        setContentView(root);
        bound = bindService(new Intent(this, ConnectionService.class), serviceConnection, BIND_AUTO_CREATE);
        render();
        if (state != null && state.getBoolean("settings")) {
            showSettings();
        }
    }

    private void positionThumb(boolean animate) {
        float target = thumbPosition * power.getWidth() * (42f / 306f);
        thumb.animate().cancel();
        if (animate && power.isLaidOut()) {
            thumb.animate().translationX(target).setDuration(180).start();
        } else {
            thumb.setTranslationX(target);
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private Dialog panel(int layout, int title) {
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(layout);
        dialog.setTitle(title);
        TextView heading = dialog.findViewById(R.id.panel_title);
        heading.setText(title);
        dialog.findViewById(R.id.panel_close).setOnClickListener(v -> dialog.dismiss());
        Window window = dialog.getWindow();
        window.setBackgroundDrawableResource(R.drawable.sheet);
        window.setDimAmount(0.48f);
        int width = getResources().getDisplayMetrics().widthPixels;
        window.setLayout(Math.min(width - dp(32), dp(420)), ViewGroup.LayoutParams.WRAP_CONTENT);
        dialog.setCanceledOnTouchOutside(true);
        return dialog;
    }

    private void summaryRow(LinearLayout parent, int icon, String label, String value) {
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
    }

    private void showSettings() {
        Dialog dialog = panel(R.layout.connection_settings, R.string.settings);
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
        RadioGroup appearance = dialog.findViewById(R.id.appearance);
        var prefs = getSharedPreferences("display", MODE_PRIVATE);
        int selected = prefs.getInt("appearance", 0);
        appearance.check(selected == 1 ? R.id.light : selected == 2 ? R.id.dark : R.id.system);
        appearance.setOnCheckedChangeListener((group, id) -> {
            int mode = id == R.id.light ? 1 : id == R.id.dark ? 2 : 0;
            if (mode != selected) {
                prefs.edit().putInt("appearance", mode).apply();
                recreate();
            }
        });
        summaryRow(summary, R.drawable.ic_gateway, "网关", Mobile.gatewayHost());
        summaryRow(summary, R.drawable.ic_session, "登录方式", "统一身份认证");
        render();
    }

    private void showLogs() {
        Dialog dialog = panel(R.layout.connection_logs, R.string.logs);
        logsDialog = dialog;
        logScroll = dialog.findViewById(R.id.log_scroll);
        dialog.setOnDismissListener(window -> {
            logsDialog = null;
            lastEvent = null;
            logScroll = null;
        });
        Button copy = dialog.findViewById(R.id.copy_logs);
        copy.setOnClickListener(view -> {
            if (service == null) {
                return;
            }
            getSystemService(ClipboardManager.class).setPrimaryClip(
                    ClipData.newPlainText("HUST Connect logs", service.connectionLog()));
            copy.setText(R.string.copied);
            copy.postDelayed(() -> copy.setText(R.string.copy_logs), 1500);
        });
        dialog.show();
        renderLogs();
    }

    private void renderLogs() {
        if (logsDialog == null) {
            return;
        }
        LinearLayout rows = logsDialog.findViewById(R.id.log_events);
        ConnectionService.LogEvent latest = service == null ? null : service.latestEvent();
        if (latest == lastEvent && rows.getChildCount() > 0) {
            return;
        }
        lastEvent = latest;
        boolean atBottom = !logScroll.canScrollVertically(1);
        rows.removeAllViews();
        logsDialog.findViewById(R.id.copy_logs).setEnabled(latest != null);
        if (latest == null) {
            TextView empty = new TextView(this);
            empty.setText(R.string.no_logs);
            empty.setGravity(Gravity.CENTER);
            empty.setTextColor(getColor(R.color.vpn_muted));
            rows.addView(empty, ViewGroup.LayoutParams.MATCH_PARENT, dp(80));
            return;
        }
        for (ConnectionService.LogEvent event : service.logEvents()) {
            View row = getLayoutInflater().inflate(R.layout.log_event, rows, false);
            TextView time = row.findViewById(R.id.time);
            time.setText(LOG_TIME.format(event.time()));
            ImageView level = row.findViewById(R.id.level);
            level.setImageTintList(ColorStateList.valueOf(getColor(
                    event.warning() ? R.color.vpn_error : R.color.vpn_idle)));
            TextView message = row.findViewById(R.id.message);
            message.setText(event.message());
            if (event.warning()) {
                message.setTextColor(getColor(R.color.vpn_error));
            }
            rows.addView(row);
        }
        if (atBottom) {
            ScrollView scroll = logScroll;
            scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private void openSystemSettings(Intent intent) {
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException ignored) {
            new AlertDialog.Builder(this).setMessage("此设备不支持该设置。")
                    .setPositiveButton("确定", null).show();
        }
    }

    private void confirmClearSession() {
        new AlertDialog.Builder(this)
                .setMessage("清除此设备保存的登录信息？")
                .setNegativeButton("取消", null)
                .setPositiveButton("清除", (dialog, button) -> {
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
        state.putBoolean("settings", settingsDialog != null);
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == REQUEST_VPN) {
            requestingVPN = false;
            if (result == RESULT_OK) {
                startVPN();
            } else {
                permissionMessage = "未获得 VPN 权限。";
                render();
            }
        }
    }

    private void startVPN() {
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
            case "connected" -> "已连接";
            case "connecting" -> "连接中…";
            case "disconnecting" -> "断开中…";
            case "disconnected" -> "未连接";
            case "waiting-network" -> "等待网络…";
            case "reconnecting" -> "重连中…";
            default -> "启动中…";
        };
        if (!heading.contentEquals(status.getText())) {
            status.setText(heading);
        }
        String actionMessage = service == null ? "" : service.message();
        boolean connectionError = actionMessage.isEmpty() && disconnected;
        if (connectionError) {
            actionMessage = permissionMessage.isEmpty() ? view.error() : permissionMessage;
        }
        issue = actionMessage;
        String subtitle = issue;
        if (connected && issue.isEmpty()) {
            long elapsed = SystemClock.elapsedRealtime() - view.connectedAt();
            subtitle = DateUtils.formatElapsedTime(elapsed / 1000);
        }
        if (!subtitle.contentEquals(detail.getText())) {
            detail.setText(subtitle);
        }
        detail.setClickable(!issue.isEmpty());
        detail.setFocusable(!issue.isEmpty());
        detail.setTextColor(getColor(connectionError ? R.color.vpn_error : R.color.vpn_muted));

        boolean wanted = service != null && service.wantsConnection();
        String action = switch (state) {
            case "connected" -> "断开连接";
            case "disconnecting" -> "断开中…";
            default -> wanted ? "取消" : getString(R.string.connect);
        };
        boolean enabled = service != null && !requestingVPN && !state.equals("disconnecting")
                && (wanted || (disconnected && !service.busy()));
        if (!action.contentEquals(power.getContentDescription())) {
            power.setContentDescription(action);
        }
        power.setEnabled(enabled);
        int position = connected ? 1 : (disconnected || service == null) && !requestingVPN ? -1 : 0;
        if (thumbPosition != position) {
            thumbPosition = position;
            positionThumb(true);
        }
        int lamp = connected ? R.color.vpn_success : position == 0 ? R.color.vpn_accent : R.color.vpn_idle;
        status.setCompoundDrawableTintList(ColorStateList.valueOf(getColor(lamp)));
        if (clearSession != null) {
            boolean canClear = service != null && disconnected && !service.busy();
            clearSession.setEnabled(canClear);
            clearSession.setAlpha(canClear ? 1f : 0.45f);
            sessionHint.setVisibility(canClear ? View.GONE : View.VISIBLE);
        }

        renderLogs();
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
