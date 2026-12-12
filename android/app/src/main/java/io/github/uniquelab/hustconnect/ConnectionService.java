// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Binder;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;
import android.webkit.CookieManager;
import android.webkit.WebStorage;

import java.io.File;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import mobile.Client;
import mobile.ClientSnapshot;
import mobile.LoginRequest;
import mobile.Mobile;
import mobile.VPNPlatform;

public final class ConnectionService extends VpnService {
    static final String CONNECT = "io.github.uniquelab.hustconnect.CONNECT";
    private static final String DISCONNECT = "io.github.uniquelab.hustconnect.DISCONNECT";
    private static final String CHANNEL = "connection";
    private static final int NOTIFICATION_ID = 1;
    private static final int LOG_LIMIT = 80;
    private static final DateTimeFormatter LOG_TIME = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);
    private static final long[] RETRY_DELAYS_MS = {1000, 2000, 5000};

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final LocalBinder binder = new LocalBinder();
    private final ArrayDeque<String> events = new ArrayDeque<>();
    private Client client;
    private ConnectivityManager connectivity;
    private Network availableNetwork;
    private Uplink uplink;
    private boolean watchingNetwork;
    private boolean foreground;
    private boolean wanted;
    private boolean busy;
    private boolean destroyed;
    private boolean startPending;
    private boolean resetConnection;
    private boolean recovering;
    private int retries;
    private long startAt;
    private long startedAttemptID;
    // Written on the main thread and checked by queued starts and Go callbacks.
    private volatile long generation;
    private String message = "";
    private String notificationStatus;

    final class LocalBinder extends Binder {
        ConnectionService service() { return ConnectionService.this; }
    }

    private record Uplink(Network network, String dns, String localPrefixes) {}
    record View(String status, String error, LoginRequest login) {}

    private final ConnectivityManager.NetworkCallback networks = new ConnectivityManager.NetworkCallback() {
        @Override
        public void onAvailable(Network available) {
            if (!watchingNetwork || destroyed || available.equals(availableNetwork)) {
                return;
            }
            availableNetwork = available;
            changeNetwork(null);
        }

        @Override
        public void onLinkPropertiesChanged(Network changed, LinkProperties properties) {
            if (!changed.equals(availableNetwork)) {
                return;
            }
            TreeSet<String> localPrefixes = new TreeSet<>();
            for (LinkAddress address : properties.getLinkAddresses()) {
                if (address.getAddress() instanceof Inet4Address) {
                    localPrefixes.add(address.toString());
                }
            }
            // Keep the preferred IPv4 server first. A secondary DNS change
            // must also rebuild the split routes for this uplink.
            LinkedHashSet<String> servers = new LinkedHashSet<>();
            InetAddress ipv6 = null;
            for (InetAddress server : properties.getDnsServers()) {
                if (server instanceof Inet4Address) {
                    servers.add(server.getHostAddress());
                } else if (ipv6 == null && !server.isLinkLocalAddress()) {
                    ipv6 = server;
                }
            }
            if (servers.isEmpty() && ipv6 != null) {
                servers.add(ipv6.getHostAddress());
            }
            changeNetwork(servers.isEmpty() ? null :
                    new Uplink(changed, String.join("\n", servers), String.join("\n", localPrefixes)));
        }

        @Override
        public void onLost(Network lost) {
            if (lost.equals(availableNetwork)) {
                availableNetwork = null;
                changeNetwork(null);
            }
        }
    };

    private void watchNetwork() {
        // A default-network callback can report this app's own VPN.
        NetworkRequest request = new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build();
        connectivity.requestNetwork(request, networks, main);
        watchingNetwork = true;
    }

    private void unwatchNetwork() {
        if (watchingNetwork) {
            watchingNetwork = false;
            connectivity.unregisterNetworkCallback(networks);
        }
        availableNetwork = null;
        uplink = null;
    }

    private VPNPlatform platform(Network network, long owner) {
        return new VPNPlatform() {
            @Override
            public boolean protectSocket(int fd) {
                if (owner != generation || !protect(fd)) {
                    return false;
                }
                // The duplicate shares the socket; Java closes only the duplicate.
                try (ParcelFileDescriptor socket = ParcelFileDescriptor.fromFd(fd)) {
                    network.bindSocket(socket.getFileDescriptor());
                    return owner == generation;
                } catch (IOException | RuntimeException failure) {
                    return false;
                }
            }

            @Override
            public int establishTUN(String address, String dns, String routes, int mtu) throws IOException {
                if (owner != generation) {
                    throw new IOException("The selected VPN network changed.");
                }
                Builder builder = new Builder()
                        .setSession("HUST Connect")
                        .setMtu(mtu)
                        .setBlocking(false)
                        .setUnderlyingNetworks(new Network[]{network})
                        .addDnsServer(dns);
                addPrefix(builder, address, true);
                for (String route : routes.split("\n")) {
                    addPrefix(builder, route, false);
                }
                try (ParcelFileDescriptor tun = builder.establish()) {
                    if (tun == null) {
                        throw new IOException("VPN permission was revoked");
                    }
                    if (owner != generation) {
                        throw new IOException("The selected VPN network changed.");
                    }
                    return tun.detachFd();
                }
            }
        };
    }

    private static void addPrefix(Builder builder, String cidr, boolean address) {
        int slash = cidr.indexOf('/');
        String host = cidr.substring(0, slash);
        int length = Integer.parseInt(cidr.substring(slash + 1));
        if (address) {
            builder.addAddress(host, length);
        } else {
            builder.addRoute(host, length);
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        String traceTag = "HustConnectRoute";
        Mobile.setRouteLogger(Log.isLoggable(traceTag, Log.DEBUG)
                ? line -> Log.d(traceTag, line)
                : null);
        client = Mobile.newClient(new File(getNoBackupFilesDir(), "client-data.json").getPath());
        connectivity = getSystemService(ConnectivityManager.class);
        logEvent("Ready");
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, "Campus connection", NotificationManager.IMPORTANCE_LOW));
    }

    @Override
    public IBinder onBind(Intent intent) {
        return SERVICE_INTERFACE.equals(intent.getAction()) ? super.onBind(intent) : binder;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? "" : intent.getAction();
        if (CONNECT.equals(action)) {
            if (prepare(this) != null) {
                disconnect();
                message = "VPN permission is required.";
                logEvent(message);
                if (!foreground) {
                    stopSelf(startId);
                }
                return START_NOT_STICKY;
            }
            if (!foreground) {
                notificationStatus = "Connecting";
                try {
                    startForeground(NOTIFICATION_ID, notification(notificationStatus));
                    foreground = true;
                    watchNetwork();
                    logEvent(notificationStatus);
                } catch (RuntimeException failure) {
                    message = "Could not start the VPN service.";
                    logEvent(message);
                    foreground = false;
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf(startId);
                    return START_NOT_STICKY;
                }
            }
            if (!wanted && !busy && client.snapshot().status().equals("disconnected")) {
                generation++;
                wanted = true;
                startPending = true;
                resetConnection = false;
                recovering = false;
                retries = 0;
                startAt = 0;
                startedAttemptID = 0;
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

    String connectionLog() { return String.join("\n", events); }

    private void logEvent(String event) {
        if (event.isEmpty()) {
            return;
        }
        if (events.size() == LOG_LIMIT) {
            events.removeFirst();
        }
        events.addLast(LocalTime.now().format(LOG_TIME) + "  " + event);
    }

    private static String connectionError(String errorCode) {
        return switch (errorCode) {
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

    View view() {
        return view(client.snapshot());
    }

    private View view(ClientSnapshot snapshot) {
        String state = status(snapshot.status());
        return new View(state, connectionError(snapshot.errorCode()),
                state.equals("connecting") ? snapshot.pendingLogin() : null);
    }

    private String status(String state) {
        if (wanted && uplink == null) {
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
        generation++;
        wanted = false;
        startPending = false;
        message = "";
        wake();
    }

    void forget() {
        if (busy || wanted || !client.snapshot().status().equals("disconnected")) {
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

    private void changeNetwork(Uplink replacement) {
        if (!watchingNetwork || destroyed || Objects.equals(uplink, replacement)) {
            return;
        }
        generation++;
        uplink = replacement;
        if (wanted) {
            // The initial network is normal startup, not a recovery attempt.
            resetConnection = startedAttemptID != 0 || busy;
            recovering |= resetConnection;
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
                if (result != null) {
                    message = result;
                    logEvent(result);
                }
                busy = false;
                wake();
            }
        });
    }

    private void finishStart(long owner, long attemptID) {
        main.post(() -> {
            if (destroyed) {
                return;
            }
            busy = false;
            if (owner == generation) {
                if (attemptID == 0) {
                    wanted = false;
                    message = "Could not start the VPN.";
                    logEvent(message);
                } else {
                    startedAttemptID = attemptID;
                    message = "";
                }
            }
            wake();
        });
    }

    private void updateConnection(ClientSnapshot snapshot) {
        String state = snapshot.status();
        boolean disconnected = state.equals("disconnected");
        if (!wanted || resetConnection || uplink == null) {
            if (!disconnected) {
                if (!busy && !state.equals("disconnecting")) {
                    busy = true;
                    long owner = generation;
                    worker.execute(() -> {
                        boolean stopped = client.stop();
                        main.post(() -> {
                            if (!destroyed) {
                                if (!stopped && owner == generation) {
                                    message = "Connection cleanup did not finish cleanly.";
                                    logEvent(message);
                                }
                                busy = false;
                                wake();
                            }
                        });
                    });
                }
                return;
            }
            if (!wanted || uplink == null || busy) {
                return;
            }
            resetConnection = false;
        }
        if (busy) {
            return;
        }
        if (state.equals("connected")) {
            recovering = true;
            retries = 0;
        } else if (disconnected && startPending && SystemClock.elapsedRealtime() >= startAt) {
            startPending = false;
            busy = true;
            Uplink selected = uplink;
            long owner = generation;
            worker.execute(() -> {
                boolean started = owner == generation && client.startVPN(platform(selected.network(), owner),
                        selected.dns(), selected.localPrefixes());
                finishStart(owner, started ? client.snapshot().attemptID() : 0);
            });
        } else if (disconnected && !startPending) {
            if (recovering && startedAttemptID != 0 && snapshot.attemptID() == startedAttemptID
                    && retries < RETRY_DELAYS_MS.length && isRetryable(snapshot.errorCode())) {
                startAt = SystemClock.elapsedRealtime() + RETRY_DELAYS_MS[retries++];
                startPending = true;
            } else {
                wanted = false;
            }
        }
    }

    private static boolean isRetryable(String code) {
        return switch (code) {
            case "gateway", "resources", "tunnel", "connection", "vpn-underlay" -> true;
            default -> false;
        };
    }

    private final Runnable updateForeground = new Runnable() {
        @Override
        public void run() {
            if (!foreground) {
                return;
            }
            ClientSnapshot snapshot = client.snapshot();
            updateConnection(snapshot);
            View view = view(snapshot);
            String state = view.status();
            if (state.equals("disconnected") && !busy) {
                logEvent("Disconnected");
                logEvent(view.error());
                foreground = false;
                unwatchNetwork();
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                return;
            }
            String text = switch (state) {
                case "connected" -> "Connected";
                case "disconnecting" -> "Disconnecting";
                case "waiting-network" -> "Waiting for network";
                case "reconnecting" -> "Reconnecting";
                default -> view.login() == null ? "Connecting" : "HUST sign-in required";
            };
            if (!text.equals(notificationStatus)) {
                notificationStatus = text;
                logEvent(text);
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
                .setContentTitle(getString(R.string.app_name))
                .setContentText(status)
                .setContentIntent(open)
                .setOngoing(true)
                .addAction(new Notification.Action.Builder(android.R.drawable.ic_menu_close_clear_cancel,
                        "Disconnect", stop).build())
                .build();
    }

    @Override
    public void onRevoke() {
        main.post(() -> {
            if (!destroyed) {
                disconnect();
                message = "VPN permission was revoked.";
                logEvent(message);
            }
        });
    }

    @Override
    public void onDestroy() {
        destroyed = true;
        generation++;
        unwatchNetwork();
        main.removeCallbacksAndMessages(null);
        worker.execute(client::stop);
        worker.shutdown();
        super.onDestroy();
    }
}
