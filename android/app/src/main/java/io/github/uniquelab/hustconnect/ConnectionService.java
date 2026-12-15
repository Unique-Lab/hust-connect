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
import java.util.ArrayDeque;
import java.util.LinkedHashSet;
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
    private final ConnectionPlan plan = new ConnectionPlan();

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final LocalBinder binder = new LocalBinder();
    private final ArrayDeque<LogEvent> events = new ArrayDeque<>();
    private Client client;
    private ConnectivityManager connectivity;
    private Network availableNetwork;
    private Uplink uplink;
    private boolean watchingNetwork;
    private boolean foreground;
    private boolean destroyed;
    private String message = "";
    private String notificationStatus;

    final class LocalBinder extends Binder {
        ConnectionService service() { return ConnectionService.this; }
    }

    private record Uplink(Network network, String dns, String localPrefixes) {}
    record View(ConnectionPlan.State status, String error, LoginRequest login, long connectedAt) {}

    private View current = new View(ConnectionPlan.State.DISCONNECTED, "", null, 0);
    private final java.util.Set<Runnable> listeners = new java.util.HashSet<>();

    void observe(Runnable listener) { listeners.add(listener); }
    void removeObserver(Runnable listener) { listeners.remove(listener); }
    private void notifyViews() { listeners.forEach(Runnable::run); }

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
                if (owner != plan.generation || !protect(fd)) {
                    return false;
                }
                // The duplicate shares the socket; Java closes only the duplicate.
                try (ParcelFileDescriptor socket = ParcelFileDescriptor.fromFd(fd)) {
                    network.bindSocket(socket.getFileDescriptor());
                    return owner == plan.generation;
                } catch (IOException | RuntimeException failure) {
                    return false;
                }
            }

            @Override
            public int establishTUN(String address, String dns, String routes, int mtu) throws IOException {
                if (owner != plan.generation) {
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
                    if (owner != plan.generation) {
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
        logEvent(getString(R.string.ready));
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel(CHANNEL, getString(R.string.connection_channel), NotificationManager.IMPORTANCE_LOW));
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
                message = getString(R.string.permission_needed);
                logEvent(message, true);
                notifyViews();
                if (!foreground) {
                    stopSelf(startId);
                }
                return START_NOT_STICKY;
            }
            if (!foreground) {
                notificationStatus = getString(R.string.connecting);
                try {
                    startForeground(NOTIFICATION_ID, notification(notificationStatus));
                    foreground = true;
                    watchNetwork();
                    logEvent(notificationStatus);
                } catch (RuntimeException failure) {
                    message = getString(R.string.service_failed);
                    logEvent(message, true);
                    foreground = false;
                    notifyViews();
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf(startId);
                    return START_NOT_STICKY;
                }
            }
            if (!plan.wanted && !plan.busy && client.snapshot().status().equals("disconnected")) {
                plan.connect(SystemClock.elapsedRealtime());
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
    boolean busy() { return plan.busy; }
    boolean wantsConnection() { return plan.wanted; }
    String message() { return message; }

    record LogEvent(LocalTime time, String message, boolean warning, String raw) {}

    Iterable<LogEvent> logEvents() { return events; }
    LogEvent latestEvent() { return events.peekLast(); }

    String connectionLog() {
        return events.stream().map(LogEvent::raw).collect(java.util.stream.Collectors.joining("\n"));
    }

    private void logEvent(String event) {
        logEvent(event, false);
    }

    private void logEvent(String event, boolean warning) {
        if (event.isEmpty()) {
            return;
        }
        if (events.size() == LOG_LIMIT) {
            events.removeFirst();
        }
        events.addLast(new LogEvent(LocalTime.now(), event, warning, Mobile.formatLog(event, warning)));
    }

    private String connectionError(String errorCode) {
        return switch (errorCode) {
            case "" -> "";
            case "login-canceled" -> getString(R.string.error_login_canceled);
            case "login-timeout" -> getString(R.string.error_login_timeout);
            case "login-origin" -> getString(R.string.error_login_origin);
            case "login-response" -> getString(R.string.error_login_response);
            case "session-expired" -> getString(R.string.error_session_expired);
            case "vpn-interface" -> getString(R.string.error_vpn_interface);
            case "vpn-underlay" -> getString(R.string.error_vpn_underlay);
            case "gateway-certificate" -> getString(R.string.error_gateway_certificate);
            case "gateway" -> getString(R.string.error_gateway);
            case "sign-in" -> getString(R.string.error_sign_in);
            case "resources" -> getString(R.string.error_resources);
            case "tunnel" -> getString(R.string.error_tunnel);
            default -> getString(R.string.error_connection);
        };
    }

    View view() { return current; }

    private View view(ClientSnapshot snapshot) {
        ConnectionPlan.State state = plan.status(snapshot.status(), uplink != null);
        // Anchor once per connection so elapsedRealtime includes device sleep.
        long start = 0;
        if (state == ConnectionPlan.State.CONNECTED) {
            start = current.status() == state ? current.connectedAt()
                    : SystemClock.elapsedRealtime() - snapshot.onlineMillis();
        }
        return new View(state, connectionError(snapshot.errorCode()),
                state == ConnectionPlan.State.CONNECTING ? snapshot.pendingLogin() : null, start);
    }

    static int label(ConnectionPlan.State state) {
        return switch (state) {
            case STARTING -> R.string.starting;
            case CONNECTED -> R.string.connected;
            case DISCONNECTED -> R.string.disconnected;
            case CONNECTING -> R.string.connecting;
            case DISCONNECTING -> R.string.disconnecting;
            case WAITING_NETWORK -> R.string.waiting_network;
            case RECONNECTING -> R.string.reconnecting;
        };
    }

    void disconnect() {
        plan.disconnect();
        message = "";
        wake();
    }

    void forget() {
        if (plan.busy || plan.wanted || !client.snapshot().status().equals("disconnected")) {
            return;
        }
        plan.busy = true;
        message = "";
        notifyViews();
        worker.execute(() -> {
            if (!client.clearSession()) {
                finishAction(getString(R.string.clear_failed), true);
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
                            finishAction(getString(R.string.cleared), false);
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
        uplink = replacement;
        plan.networkChanged(SystemClock.elapsedRealtime());
        if (plan.wanted) {
            wake();
        }
    }

    private void wake() {
        main.removeCallbacks(updateForeground);
        if (foreground && !destroyed) {
            main.post(updateForeground);
        }
    }

    private void finishAction(String result, boolean warning) {
        main.post(() -> {
            if (!destroyed) {
                if (result != null) {
                    message = result;
                    logEvent(result, warning);
                }
                plan.busy = false;
                notifyViews();
            }
        });
    }

    private void finishStart(long owner, long attemptID) {
        main.post(() -> {
            if (destroyed) {
                return;
            }
            if (plan.finishStart(owner, attemptID)) {
                if (attemptID == 0) {
                    message = getString(R.string.start_failed);
                    logEvent(message, true);
                } else {
                    message = "";
                }
            }
            wake();
        });
    }

    private void updateConnection(ClientSnapshot snapshot) {
        ConnectionPlan.Action action = plan.next(snapshot.status(), uplink != null, snapshot.attemptID(),
                snapshot.retryable(), SystemClock.elapsedRealtime());
        long owner = plan.generation;
        if (action == ConnectionPlan.Action.STOP) {
            worker.execute(() -> {
                boolean stopped = client.stop();
                main.post(() -> {
                    if (!destroyed) {
                        if (!stopped && owner == plan.generation) {
                            message = getString(R.string.cleanup_failed);
                            logEvent(message, true);
                        }
                        plan.busy = false;
                        wake();
                    }
                });
            });
        } else if (action == ConnectionPlan.Action.START) {
            Uplink selected = uplink;
            worker.execute(() -> {
                boolean started = owner == plan.generation && client.startVPN(platform(selected.network(), owner),
                        selected.dns(), selected.localPrefixes());
                finishStart(owner, started ? client.snapshot().attemptID() : 0);
            });
        }
    }

    private final Runnable updateForeground = new Runnable() {
        @Override
        public void run() {
            if (!foreground) {
                return;
            }
            ClientSnapshot snapshot = client.snapshot();
            updateConnection(snapshot);
            current = view(snapshot);
            ConnectionPlan.State state = current.status();
            if (state == ConnectionPlan.State.DISCONNECTED && !plan.busy) {
                logEvent(getString(R.string.disconnected));
                logEvent(current.error(), true);
                notifyViews();
                foreground = false;
                unwatchNetwork();
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                return;
            }
            String text = getString(current.login() == null ? label(state) : R.string.login_required);
            if (!text.equals(notificationStatus)) {
                notificationStatus = text;
                logEvent(text);
                getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, notification(text));
            }
            notifyViews();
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
                        getString(R.string.disconnect), stop).build())
                .build();
    }

    @Override
    public void onRevoke() {
        main.post(() -> {
            if (!destroyed) {
                disconnect();
                message = getString(R.string.permission_revoked);
                logEvent(message, true);
                notifyViews();
            }
        });
    }

    @Override
    public void onDestroy() {
        destroyed = true;
        listeners.clear();
        plan.disconnect();
        unwatchNetwork();
        main.removeCallbacksAndMessages(null);
        worker.execute(client::stop);
        worker.shutdown();
        super.onDestroy();
    }
}
