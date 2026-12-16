// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package io.github.uniquelab.hustconnect;

import static io.github.uniquelab.hustconnect.ConnectionPlan.Action.*;

public final class ConnectionPlanTest {
    public static void main(String[] args) {
        if (!ConnectionPlanTest.class.desiredAssertionStatus()) {
            throw new IllegalStateException("Run with java -ea");
        }
        interruptedStart();
        waitingForNetwork();
        initialNetworkDelay();
        displayState();
        quickDisconnect();
        networkSwitchAndLateStart();
        cancelRecovery();
        initialFailureAndStaleAttempt();
        retryBudgetAndReset();
    }

    private static void interruptedStart() {
        ConnectionPlan plan = new ConnectionPlan();
        plan.connect(0);
        assert plan.next("disconnected", true, 0, false, 0) == START;
        long owner = plan.generation;
        plan.disconnect();
        plan.disconnect();
        assert !plan.finishStart(owner, 7);
        assert plan.status("connecting", true) == ConnectionPlan.State.DISCONNECTING;
        assert plan.next("connecting", true, 7, false, 100) == STOP;
        assert plan.next("connecting", true, 7, false, 101) == WAIT;
        plan.busy = false;
        assert plan.next("disconnecting", true, 7, false, 102) == WAIT;
        assert plan.next("disconnected", true, 7, false, 103) == WAIT;
        plan.connect(0);
        assert plan.next("disconnected", true, 7, false, 104) == START;
        assert plan.finishStart(plan.generation, 0);
        assert !plan.wanted;
        assert plan.status("disconnected", true) == ConnectionPlan.State.DISCONNECTED;
    }

    private static void initialNetworkDelay() {
        ConnectionPlan plan = new ConnectionPlan();
        plan.connect(5000);
        assert plan.next("disconnected", false, 0, false, 5000) == WAIT;
        assert plan.status("disconnected", false) == ConnectionPlan.State.CONNECTING;
        assert plan.next("disconnected", false, 0, false, 5500) == WAIT;
        assert plan.status("disconnected", false) == ConnectionPlan.State.WAITING_NETWORK;
        plan.disconnect();
        assert plan.status("disconnected", false) == ConnectionPlan.State.DISCONNECTED;
    }

    private static void waitingForNetwork() {
        ConnectionPlan plan = started();
        assert plan.next("connected", true, 3, false, 10) == WAIT;
        plan.networkChanged(20);
        assert plan.next("connected", false, 3, true, 20) == STOP;
        plan.busy = false;
        for (long now : new long[]{100, 1000, 10000}) {
            assert plan.next("disconnected", false, 3, true, now) == WAIT;
            assert plan.wanted;
        }
        plan.networkChanged(10000);
        assert plan.next("disconnected", true, 3, true, 10999) == WAIT;
        assert plan.next("disconnected", true, 3, true, 11000) == START;
    }

    private static void quickDisconnect() {
        ConnectionPlan plan = started();
        assert plan.next("connected", true, 3, false, 100) == WAIT;
        plan.disconnect();
        assert plan.next("connected", true, 3, false, 200) == STOP;
        assert plan.status("connected", true) == ConnectionPlan.State.CONNECTED;
        assert plan.next("disconnecting", true, 3, false, 700) == WAIT;
        assert plan.status("disconnecting", true) == ConnectionPlan.State.DISCONNECTING;
        plan.busy = false;
        assert plan.status("disconnected", true) == ConnectionPlan.State.DISCONNECTED;
    }

    private static void displayState() {
        ConnectionPlan plan = new ConnectionPlan();
        assert plan.status("disconnected", true) == ConnectionPlan.State.DISCONNECTED;
        plan.connect(0);
        assert plan.status("disconnected", true) == ConnectionPlan.State.CONNECTING;
        assert plan.status("connected", true) == ConnectionPlan.State.CONNECTED;
        assert plan.status("connected", false) == ConnectionPlan.State.WAITING_NETWORK;
        plan.disconnect();
        assert plan.status("connected", true) == ConnectionPlan.State.DISCONNECTING;
        assert plan.status("disconnected", false) == ConnectionPlan.State.DISCONNECTED;
    }

    private static void networkSwitchAndLateStart() {
        ConnectionPlan plan = new ConnectionPlan();
        plan.connect(0);
        assert plan.next("disconnected", false, 0, false, 0) == WAIT;
        assert plan.status("disconnected", false) == ConnectionPlan.State.CONNECTING;
        plan.networkChanged(10);
        assert plan.status("disconnected", true) == ConnectionPlan.State.CONNECTING;
        assert plan.next("disconnected", true, 0, false, 1010) == START;
        long old = plan.generation;
        plan.networkChanged(1100);
        plan.networkChanged(1200);
        assert !plan.finishStart(old, 0);
        assert plan.next("connecting", true, 1, false, 1300) == STOP;
        plan.busy = false;
        assert plan.next("disconnected", true, 1, false, 2199) == WAIT;
        assert plan.next("disconnected", true, 1, false, 2200) == START;
        plan.disconnect();
        assert !plan.finishStart(plan.generation - 1, 2);
        assert plan.next("connected", true, 2, false, 2300) == STOP;
        assert !plan.wanted;
    }

    private static ConnectionPlan started() {
        ConnectionPlan plan = new ConnectionPlan();
        plan.connect(0);
        assert plan.next("disconnected", true, 0, false, 0) == START;
        assert plan.next("disconnected", true, 0, false, 1) == WAIT;
        assert plan.finishStart(plan.generation, 3);
        return plan;
    }

    private static void initialFailureAndStaleAttempt() {
        ConnectionPlan plan = started();
        assert plan.next("disconnected", true, 3, true, 100) == WAIT;
        assert !plan.wanted;

        plan = started();
        assert plan.next("connected", true, 3, false, 100) == WAIT;
        assert plan.next("disconnected", true, 2, true, 200) == WAIT;
        assert !plan.wanted;
    }

    private static void retryBudgetAndReset() {
        ConnectionPlan plan = started();
        long attempt = 3;
        long now = 100;
        for (int cycle = 0; cycle < 2; cycle++) {
            assert plan.next("connected", true, attempt, false, now++) == WAIT;
            for (long delay : new long[]{1000, 2000, 5000}) {
                assert plan.next("disconnected", true, attempt, true, now) == WAIT;
                now += delay;
                assert plan.next("disconnected", true, attempt, true, now - 1) == WAIT;
                assert plan.next("disconnected", true, attempt, true, now) == START;
                attempt++;
                assert plan.finishStart(plan.generation, attempt);
            }
        }
        assert plan.next("disconnected", true, attempt, true, now) == WAIT;
        assert !plan.wanted;
    }

    private static void cancelRecovery() {
        for (boolean retryable : new boolean[]{false, true}) {
            ConnectionPlan plan = started();
            assert plan.next("connected", true, 3, false, 100) == WAIT;
            assert plan.next("disconnected", true, 3, retryable, 200) == WAIT;
            assert plan.wanted == retryable;
            if (retryable) {
                assert plan.status("disconnected", true) == ConnectionPlan.State.RECONNECTING;
                plan.disconnect();
                assert plan.next("disconnected", true, 3, true, 1200) == WAIT;
            }
        }
    }
}
