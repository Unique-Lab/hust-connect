// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

// Main-thread decisions. Queued starts and Go callbacks also read generation.
final class ConnectionPlan {
    enum State { STARTING, DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, WAITING_NETWORK, RECONNECTING }
    enum Action { WAIT, START, STOP }

    private static final long[] RETRY_DELAYS_MS = {1000, 2000, 5000};
    volatile long generation;
    boolean wanted;
    boolean busy;
    private boolean startPending;
    private boolean resetConnection;
    private boolean recovering;
    private int retries;
    private long startAt;
    private long startedAttemptID;

    private long initialNetworkDeadline;
    private boolean stoppingConnected;

    void connect(long now) {
        // The first snapshot can arrive before Android reports the current network.
        initialNetworkDeadline = now + 500;
        generation++;
        wanted = true;
        startPending = true;
        resetConnection = false;
        recovering = false;
        retries = 0;
        startAt = 0;
        startedAttemptID = 0;
    }

    void disconnect() {
        generation++;
        wanted = false;
        startPending = false;
    }

    void networkChanged(long now) {
        generation++;
        if (wanted) {
            // The initial network is normal startup, not a recovery attempt.
            resetConnection = startedAttemptID != 0 || busy;
            recovering |= resetConnection;
            startPending = true;
            startAt = now + RETRY_DELAYS_MS[0];
        }
    }

    boolean finishStart(long owner, long attemptID) {
        busy = false;
        if (owner != generation) {
            return false;
        }
        startedAttemptID = attemptID;
        wanted = attemptID != 0;
        return true;
    }

    State status(String state, boolean online) {
        if (!wanted) {
            // Keep the switch in place until stop finishes or the next service tick.
            if (stoppingConnected && state.equals("connected")) return State.CONNECTED;
            return state.equals("disconnected") ? State.DISCONNECTED : State.DISCONNECTING;
        }
        if (!online) {
            return initialNetworkDeadline != 0 && state.equals("disconnected")
                    ? State.CONNECTING : State.WAITING_NETWORK;
        }
        if (resetConnection || (recovering && startPending)) {
            return State.RECONNECTING;
        }
        return switch (state) {
            case "connected" -> State.CONNECTED;
            case "disconnecting" -> State.DISCONNECTING;
            default -> State.CONNECTING;
        };
    }

    Action next(String state, boolean online, long attemptID, boolean retryable, long now) {
        stoppingConnected = false;
        if (online || now >= initialNetworkDeadline) {
            initialNetworkDeadline = 0;
        }
        if (busy) {
            return Action.WAIT;
        }
        boolean disconnected = state.equals("disconnected");
        if (!wanted || resetConnection || !online) {
            if (!disconnected && !state.equals("disconnecting")) {
                stoppingConnected = !wanted && state.equals("connected");
                busy = true;
                return Action.STOP;
            }
            if (!disconnected || !wanted || !online) {
                return Action.WAIT;
            }
            resetConnection = false;
        }
        if (state.equals("connected")) {
            recovering = true;
            retries = 0;
        } else if (disconnected && startPending) {
            if (now >= startAt) {
                startPending = false;
                busy = true;
                return Action.START;
            }
        } else if (disconnected) {
            if (recovering && startedAttemptID != 0 && attemptID == startedAttemptID
                    && retries < RETRY_DELAYS_MS.length && retryable) {
                startAt = now + RETRY_DELAYS_MS[retries++];
                startPending = true;
            } else {
                wanted = false;
            }
        }
        return Action.WAIT;
    }
}
