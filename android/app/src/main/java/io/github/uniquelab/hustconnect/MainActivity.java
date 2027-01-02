// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.Manifest;
import android.animation.ObjectAnimator;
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
import android.graphics.drawable.LayerDrawable;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.ViewGroup;
import android.view.Window;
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
import java.util.Locale;

import mobile.LoginRequest;

public final class MainActivity extends Activity {
    private static final int REQUEST_VPN = 2;

    private final Runnable refresh = this::render;
    private ConnectionService service;
    private boolean bound;
    private boolean visible;
    private FrameLayout root;
    private ScrollView home;
    private LoginPage login;
    private Dialog settingsDialog;
    private Dialog logsDialog;
    private ConnectionService.LogEvent lastEvent;
    private Button clearSession;
    private TextView sessionHint;
    private TextView status;
    private LayerDrawable lamp;
    private ObjectAnimator pulse;
    private TextView detail;
    private View power;
    private ImageView thumb;
    private int thumbPosition;
    private final PowerGesture gesture = new PowerGesture();
    private int issue;
    private boolean showingClock;
    private boolean requestingVPN;
    private boolean permissionDenied;
    private Object backCallback;

    private final ServiceConnection serviceConnection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((ConnectionService.LocalBinder) binder).service();
            if (visible) service.observe(refresh);
            render();
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            render();
        }
    };

    private static final DateTimeFormatter LOG_TIME = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);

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
        if (state != null) permissionDenied = state.getBoolean("permissionDenied");
        root = new FrameLayout(this);
        root.setFitsSystemWindows(true);
        root.setBackgroundResource(R.drawable.shell);

        home = (ScrollView) getLayoutInflater().inflate(R.layout.connection_home, root, false);
        status = home.findViewById(R.id.connection_status);
        lamp = (LayerDrawable) status.getCompoundDrawablesRelative()[0].mutate();
        pulse = ObjectAnimator.ofInt(lamp, "alpha", 255, 126);
        pulse.setDuration(1400);
        pulse.setRepeatCount(ObjectAnimator.INFINITE);
        pulse.setRepeatMode(ObjectAnimator.REVERSE);
        detail = home.findViewById(R.id.connection_detail);
        power = home.findViewById(R.id.power);
        thumb = home.findViewById(R.id.thumb);
        power.addOnLayoutChangeListener((v, l, t, r, b, oldL, oldT, oldR, oldB) -> {
            if (r - l != oldR - oldL || b - t != oldB - oldT) {
                positionThumb(false);
            }
        });
        power.setOnClickListener(view -> {
            view.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
            toggleConnection();
        });
        power.setOnTouchListener(gesture);
        detail.setOnClickListener(view -> {
            if (issue != 0) {
                AlertDialog.Builder dialog = new AlertDialog.Builder(this).setMessage(issue)
                        .setNegativeButton(R.string.close, null);
                if (canRetry()) {
                    dialog.setPositiveButton(R.string.retry, (d, button) -> {
                        if (canRetry()) toggleConnection();
                    });
                }
                dialog.show();
            }
        });
        home.findViewById(R.id.system_vpn).setOnClickListener(view ->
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

    private boolean canStart() {
        return service != null && !requestingVPN && !service.busy() && !service.wantsConnection()
                && service.view().status() == ConnectionPlan.State.DISCONNECTED;
    }

    private boolean canRetry() {
        return canStart() && issue != 0 && issue != R.string.cleared && issue != R.string.clear_failed
                && issue != R.string.error_login_canceled;
    }

    private float trackScale() {
        return Math.min(power.getWidth() / 306f, power.getHeight() / 92f);
    }

    private final class PowerGesture implements View.OnTouchListener {
        private int slop;
        private boolean active, dragging;
        private float downX, downY;
        private int start;

        @Override
        public boolean onTouch(View view, MotionEvent event) {
            if (!active && event.getActionMasked() != MotionEvent.ACTION_DOWN) return true;
            float dx = event.getX() - downX;
            float dy = event.getY() - downY;
            float scale = trackScale();
            switch (event.getActionMasked()) {
                case MotionEvent.ACTION_DOWN -> {
                    active = true;
                    slop = ViewConfiguration.get(view.getContext()).getScaledTouchSlop();
                    downX = event.getX();
                    downY = event.getY();
                    start = thumbPosition;
                }
                case MotionEvent.ACTION_MOVE -> {
                    if (!dragging && Math.abs(dx) > slop && Math.abs(dx) > Math.abs(dy)) {
                        dragging = true;
                        view.getParent().requestDisallowInterceptTouchEvent(true);
                        thumb.animate().cancel();
                    }
                    if (dragging && start != 0 && start == thumbPosition) {
                        float travel = Math.max(-43 * scale, Math.min(43 * scale, start * 43 * scale + dx));
                        thumb.setTranslationX(6 * scale + travel);
                    }
                }
                case MotionEvent.ACTION_UP -> {
                    boolean activate = dragging ? start != 0 && -start * dx >= 43 * scale
                            : Math.abs(dx) <= slop && Math.abs(dy) <= slop;
                    active = dragging = false;
                    if (activate && start == thumbPosition) view.performClick();
                    positionThumb(true);
                }
                case MotionEvent.ACTION_CANCEL, MotionEvent.ACTION_POINTER_DOWN -> cancel();
            }
            return true;
        }

        void cancel() {
            if (!active) return;
            active = dragging = false;
            positionThumb(true);
        }
    }

    private void positionThumb(boolean animate) {
        if (thumb.getWidth() == 0) return;
        // Track end centers are (116, 46) and (202, 46) in the 306×92 artwork.
        float scale = trackScale();
        float target = (6 + thumbPosition * 43) * scale;
        float thumbScale = 82 * scale / thumb.getWidth();
        thumb.setScaleX(thumbScale);
        thumb.setScaleY(thumbScale);
        // The lower bevel puts the visible center 5 px below center in the 3x asset.
        thumb.setTranslationY(-5f / 3f * scale);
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
        if (Build.VERSION.SDK_INT >= 28) heading.setAccessibilityHeading(true);
        dialog.findViewById(R.id.panel_close).setOnClickListener(v -> dialog.dismiss());
        Window window = dialog.getWindow();
        window.setBackgroundDrawableResource(R.drawable.sheet);
        window.setDimAmount(0.48f);
        window.setGravity(Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        window.setWindowAnimations(R.style.SheetMotion);
        int width = getResources().getDisplayMetrics().widthPixels;
        window.setLayout(Math.min(width, dp(460)), ViewGroup.LayoutParams.WRAP_CONTENT);
        dialog.setCanceledOnTouchOutside(true);
        return dialog;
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
        dialog.findViewById(R.id.notification_settings).setOnClickListener(view ->
                openSystemSettings(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                        .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName())));
        clearSession = dialog.findViewById(R.id.clear_session);
        sessionHint = dialog.findViewById(R.id.clear_session_hint);
        clearSession.setOnClickListener(view -> confirmClearSession());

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
        render();
    }

    private void showLogs() {
        Dialog dialog = panel(R.layout.connection_logs, R.string.logs);
        logsDialog = dialog;
        dialog.setOnDismissListener(window -> {
            logsDialog = null;
            lastEvent = null;
        });
        Button copy = dialog.findViewById(R.id.copy_logs);
        copy.setOnClickListener(view -> {
            if (service == null) {
                return;
            }
            getSystemService(ClipboardManager.class).setPrimaryClip(
                    ClipData.newPlainText(getString(R.string.logs), diagnosticText()));
            copy.setText(R.string.copied);
            copy.postDelayed(() -> copy.setText(R.string.copy_logs), 1500);
        });
        dialog.findViewById(R.id.clear_logs).setOnClickListener(view -> {
            if (service != null) {
                copy.setText(R.string.copy_logs);
                service.clearLogs();
            }
        });
        dialog.show();
        render();
    }

    private String diagnosticText() {
        StringBuilder text = new StringBuilder();
        for (int id : new int[]{R.id.diagnostic_status, R.id.diagnostic_detail, R.id.diagnostic_network}) {
            TextView line = logsDialog.findViewById(id);
            if (line.getVisibility() == View.VISIBLE) text.append(line.getText()).append('\n');
        }
        return text.append(service.connectionLog()).toString();
    }

    private void renderLogs(String heading, String subtitle, boolean failed) {
        if (logsDialog == null) {
            return;
        }
        TextView title = logsDialog.findViewById(R.id.diagnostic_status);
        title.setText(getString(R.string.diagnostic_status, heading));
        TextView info = logsDialog.findViewById(R.id.diagnostic_detail);
        info.setVisibility(subtitle.isEmpty() ? View.GONE : View.VISIBLE);
        info.setText(subtitle);
        info.setTextColor(getColor(failed ? R.color.vpn_error : R.color.vpn_muted));
        TextView network = logsDialog.findViewById(R.id.diagnostic_network);
        network.setText(service == null ? "" : service.networkSummary());
        Button copy = logsDialog.findViewById(R.id.copy_logs);
        copy.setEnabled(service != null);
        LinearLayout rows = logsDialog.findViewById(R.id.log_events);
        ConnectionService.LogEvent latest = service == null ? null : service.latestEvent();
        if (latest == lastEvent && rows.getChildCount() > 0) {
            return;
        }
        lastEvent = latest;
        rows.removeAllViews();
        View clear = logsDialog.findViewById(R.id.clear_logs);
        clear.setEnabled(latest != null);
        clear.setAlpha(latest == null ? 0.45f : 1f);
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
            rows.addView(row, 0);
        }
    }

    private void openSystemSettings(Intent intent) {
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException ignored) {
            new AlertDialog.Builder(this).setMessage(getString(R.string.unsupported_setting))
                    .setPositiveButton(getString(android.R.string.ok), null).show();
        }
    }

    private void confirmClearSession() {
        new AlertDialog.Builder(this)
                .setMessage(getString(R.string.clear_confirm))
                .setNegativeButton(getString(android.R.string.cancel), null)
                .setPositiveButton(getString(R.string.clear), (dialog, button) -> {
                    if (canStart()) {
                        permissionDenied = false;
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
        if (service != null) service.observe(refresh);
        render();
    }

    @Override
    protected void onStop() {
        visible = false;
        pulse.cancel();
        lamp.setAlpha(255);
        if (service != null) service.removeObserver(refresh);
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

    private void toggleConnection() {
        if (service == null) {
            return;
        }
        if (service.wantsConnection()) {
            service.disconnect();
            render();
        } else if (canStart()) {
            permissionDenied = false;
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
        state.putBoolean("permissionDenied", permissionDenied);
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
                permissionDenied = true;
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
        ConnectionService.View view = service == null ? null : service.view();
        ConnectionPlan.State state = view == null ? ConnectionPlan.State.STARTING : view.status();
        boolean connected = state == ConnectionPlan.State.CONNECTED;
        boolean disconnected = state == ConnectionPlan.State.DISCONNECTED;

        LoginRequest request = view == null ? null : view.login();
        if (login != null && (request == null || request.attemptID() != login.attemptID())) {
            closeLogin();
        }
        if (login != null) login.updateQR(request);
        if (visible && request != null && login == null) {
            closeDialogs();
            login = new LoginPage(this, service, request, this::render);
            home.setVisibility(View.GONE);
            addPage(login);
        }
        updateBackCallback();

        issue = service == null ? 0 : service.message();
        if (disconnected && permissionDenied) issue = R.string.permission_denied;
        if (canStart() && issue == 0) issue = view.error();
        boolean failed = issue != 0 && issue != R.string.cleared && issue != R.string.error_login_canceled;
        String heading = getString(canRetry() ? R.string.connection_failed : ConnectionService.label(state));
        if (!heading.contentEquals(status.getText())) status.setText(heading);
        String subtitle = issue == 0 ? "" : getString(issue);
        boolean clock = connected && issue == 0;
        if (clock != showingClock) {
            showingClock = clock;
            detail.setTypeface(getResources().getFont(clock ? R.font.connect_mono : R.font.connect_regular));
            detail.setAccessibilityLiveRegion(clock ? View.ACCESSIBILITY_LIVE_REGION_NONE : View.ACCESSIBILITY_LIVE_REGION_POLITE);
        }
        if (clock) {
            long seconds = Math.max(0, SystemClock.elapsedRealtime() - view.connectedAt()) / 1000;
            subtitle = String.format(Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60);
        } else if (failed) {
            subtitle += "  ›";
        }
        if (!subtitle.contentEquals(detail.getText())) {
            detail.setText(subtitle);
        }
        detail.setClickable(failed);
        detail.setFocusable(detail.isClickable());
        detail.setTextColor(getColor(failed ? R.color.vpn_error : R.color.vpn_muted));

        boolean wanted = service != null && service.wantsConnection();
        String action = switch (state) {
            case CONNECTED -> getString(R.string.disconnect);
            case DISCONNECTING -> heading;
            default -> wanted ? getString(android.R.string.cancel) : getString(R.string.connect);
        };
        boolean enabled = service != null && !requestingVPN && state != ConnectionPlan.State.DISCONNECTING
                && (wanted || (disconnected && !service.busy()));
        if (!action.contentEquals(power.getContentDescription())) {
            power.setContentDescription(action);
        }
        if (!enabled) gesture.cancel();
        power.setEnabled(enabled);
        int position = connected ? 1 : (disconnected || service == null) && !requestingVPN ? -1 : 0;
        if (thumbPosition != position) {
            gesture.cancel();
            thumbPosition = position;
            positionThumb(true);
        }
        int color = getColor(failed ? R.color.vpn_error
                : connected ? R.color.vpn_success : position == 0 ? R.color.vpn_accent : R.color.vpn_idle);
        lamp.findDrawableByLayerId(R.id.glow).setTint(color);
        lamp.findDrawableByLayerId(R.id.lens).setTint(color);
        boolean breathing = visible && login == null && (state == ConnectionPlan.State.CONNECTING
                || state == ConnectionPlan.State.RECONNECTING);
        if (breathing && !pulse.isStarted()) {
            pulse.start();
        } else if (!breathing && pulse.isStarted()) {
            pulse.cancel();
            lamp.setAlpha(255);
        }
        if (clearSession != null) {
            boolean canClear = canStart();
            clearSession.setEnabled(canClear);
            clearSession.setAlpha(canClear ? 1f : 0.45f);
            sessionHint.setVisibility(canClear ? View.GONE : View.VISIBLE);
        }

        renderLogs(heading, failed ? getString(issue) : subtitle, failed);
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
