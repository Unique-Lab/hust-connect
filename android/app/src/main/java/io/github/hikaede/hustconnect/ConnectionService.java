// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.hikaede.hustconnect;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.SystemClock;
import android.webkit.CookieManager;
import android.webkit.WebStorage;

import java.io.File;
import java.io.FileDescriptor;
import java.io.PrintWriter;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import mobile.Client;
import mobile.Mobile;

public final class ConnectionService extends Service {
    static final String CONNECT = "io.github.hikaede.hustconnect.CONNECT";
    private static final String DISCONNECT = "io.github.hikaede.hustconnect.DISCONNECT";
    private static final String CHANNEL = "connection";
    private static final int NOTIFICATION_ID = 1;
    private static final long[] RETRY_DELAYS_MS = {1000, 2000, 5000};

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final LocalBinder binder = new LocalBinder();
    private Client client;
    private ConnectivityManager connectivity;
    private Network network;
    private boolean foreground;
    private boolean wanted;
    private boolean busy;
    private boolean destroyed;
    private boolean startPending;
    private boolean resetConnection;
    private boolean recovering;
    private int retries;
    private long startAt;
    private long attemptStartedAt;
    private long connectMillis = -1;
    private String message = "";
    private String notificationStatus;

    final class LocalBinder extends Binder {
        ConnectionService service() { return ConnectionService.this; }
    }

    private final ConnectivityManager.NetworkCallback networks = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onAvailable(Network available) {
            changeNetwork(available);
        }

        @Override
        public void onLost(Network lost) {
            if (lost.equals(network)) {
                changeNetwork(null);
            }
        }
    };

    @Override
    public void onCreate() {
        super.onCreate();
        client = Mobile.newClient(new File(getNoBackupFilesDir(), "client-data.json").getPath());
        connectivity = getSystemService(ConnectivityManager.class);
        network = connectivity.getActiveNetwork();
        connectivity.registerDefaultNetworkCallback(networks, main);
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, "Campus connection", NotificationManager.IMPORTANCE_LOW));
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : intent.getAction();
        if (CONNECT.equals(action)) {
            if (!foreground) {
                foreground = true;
                notificationStatus = "Connecting";
                startForeground(NOTIFICATION_ID, notification(notificationStatus));
            }
            if (!wanted && !busy && client.status().equals("disconnected")) {
                wanted = true;
                startPending = true;
                resetConnection = false;
                recovering = false;
                retries = 0;
                startAt = 0;
                message = "";
            }
            wake();
        } else if (DISCONNECT.equals(action) && foreground) {
            disconnect();
        } else if (!foreground) {
            stopSelf(startId);
        }
        return START_NOT_STICKY;
    }

    Client client() { return client; }
    boolean busy() { return busy; }
    boolean wantsConnection() { return wanted; }
    String message() { return message; }
    boolean isConnected() { return status().equals("connected"); }

    String status() {
        String state = client.status();
        if (wanted && network == null) {
            return "waiting-network";
        }
        if (wanted && (resetConnection || (recovering && startPending))) {
            return "reconnecting";
        }
        if (!wanted && !state.equals("disconnected")) {
            return "disconnecting";
        }
        if (wanted && state.equals("disconnected")) {
            return "connecting";
        }
        return state;
    }

    void disconnect() {
        wanted = false;
        startPending = false;
        message = "";
        CampusProxy.INSTANCE.close();
        wake();
    }

    void forget() {
        if (busy || wanted || !client.status().equals("disconnected")) {
            return;
        }
        busy = true;
        message = "";
        worker.execute(() -> {
            if (!client.clearSession()) {
                finishAction("Could not clear the saved session.");
                return;
            }
            main.post(() -> {
                if (destroyed) {
                    return;
                }
                WebStorage.getInstance().deleteAllData();
                CookieManager cookies = CookieManager.getInstance();
                cookies.removeAllCookies(removed -> {
                    if (!destroyed) {
                        worker.execute(() -> {
                            cookies.flush();
                            finishAction("Saved session cleared.");
                        });
                    }
                });
            });
        });
    }

    private void changeNetwork(Network replacement) {
        if (destroyed || Objects.equals(network, replacement)) {
            return;
        }
        network = replacement;
        if (wanted) {
            CampusProxy.INSTANCE.close();
            resetConnection = true;
            recovering = true;
            startPending = true;
            startAt = SystemClock.elapsedRealtime() + RETRY_DELAYS_MS[0];
            wake();
        }
    }

    private void wake() {
        main.removeCallbacks(updateForeground);
        if (foreground && !destroyed) {
            main.post(updateForeground);
        }
    }

    private void finishAction(String result) {
        main.post(() -> {
            if (!destroyed) {
                message = result;
                busy = false;
                wake();
            }
        });
    }

    private void updateConnection() {
        String state = client.status();
        boolean disconnected = state.equals("disconnected");
        if (!wanted || resetConnection || network == null) {
            if (!disconnected) {
                if (!busy && !state.equals("disconnecting")) {
                    busy = true;
                    worker.execute(() -> finishAction(client.stop() ? "" : "Connection cleanup is still in progress."));
                }
                return;
            }
            if (!wanted || network == null || busy) {
                return;
            }
            resetConnection = false;
        }
        if (busy) {
            return;
        }
        if (state.equals("connected")) {
            if (attemptStartedAt != 0) {
                connectMillis = SystemClock.elapsedRealtime() - attemptStartedAt;
                attemptStartedAt = 0;
            }
            recovering = true;
            retries = 0;
        } else if (disconnected && startPending && SystemClock.elapsedRealtime() >= startAt) {
            startPending = false;
            busy = true;
            attemptStartedAt = SystemClock.elapsedRealtime();
            worker.execute(() -> finishAction(client.start() ? "" : "Could not start connection."));
        } else if (disconnected && !startPending) {
            CampusProxy.INSTANCE.close();
            if (recovering && retries < RETRY_DELAYS_MS.length && isRetryable(client.lastError())) {
                startAt = SystemClock.elapsedRealtime() + RETRY_DELAYS_MS[retries++];
                startPending = true;
            } else {
                wanted = false;
            }
        }
    }

    private static boolean isRetryable(String code) {
        return switch (code) {
            case "gateway", "resources", "tunnel", "connection" -> true;
            default -> false;
        };
    }

    private final Runnable updateForeground = new Runnable() {
        @Override
        public void run() {
            if (!foreground) {
                return;
            }
            updateConnection();
            String state = status();
            if (state.equals("disconnected") && !busy) {
                foreground = false;
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                return;
            }
            String text = switch (state) {
                case "connected" -> "Connected";
                case "disconnecting" -> "Disconnecting";
                case "waiting-network" -> "Waiting for network";
                case "reconnecting" -> "Reconnecting";
                default -> client.pendingLogin() == null ? "Connecting" : "HUST sign-in required";
            };
            if (!text.equals(notificationStatus)) {
                notificationStatus = text;
                getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, notification(text));
            }
            main.postDelayed(this, 500);
        }
    };

    private Notification notification(String status) {
        int flags = PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT;
        PendingIntent open = PendingIntent.getActivity(this, 0,
                new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), flags);
        PendingIntent stop = PendingIntent.getService(this, 1,
                new Intent(this, ConnectionService.class).setAction(DISCONNECT), flags);
        return new Notification.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_status)
                .setContentTitle("HUST Connect")
                .setContentText(status)
                .setContentIntent(open)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(android.R.drawable.ic_menu_close_clear_cancel,
                        "Disconnect", stop).build())
                .build();
    }

    @Override
    protected void dump(FileDescriptor fd, PrintWriter writer, String[] args) {
        writer.println("connection=" + status());
        writer.println("foreground=" + foreground);
        writer.println("networkAvailable=" + (network != null));
        writer.println("retryCount=" + retries);
        writer.println("lastConnectMillis=" + connectMillis);
        writer.println("webViewProxy=" + CampusProxy.INSTANCE.status());
    }

    @Override
    public void onDestroy() {
        destroyed = true;
        connectivity.unregisterNetworkCallback(networks);
        CampusProxy.INSTANCE.close();
        main.removeCallbacksAndMessages(null);
        worker.execute(client::stop);
        worker.shutdown();
        super.onDestroy();
    }
}
