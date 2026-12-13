/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

public class XrayStatisticsTest {
    @Test
    public void runningInstanceHandshakesNow() {
        final Statistics.PeerStats p = XrayStatistics.peerStats(true, 1200, 34000, 1765400000000L);
        // rx is what came down, tx what went up.
        assertEquals(34000, p.rxBytes());
        assertEquals(1200, p.txBytes());
        assertEquals(1765400000000L, p.latestHandshakeEpochMillis());
    }

    @Test
    public void stoppedInstanceHasNoHandshake() {
        final Statistics.PeerStats p = XrayStatistics.peerStats(false, 1200, 34000, 1765400000000L);
        assertEquals(0, p.latestHandshakeEpochMillis());
        // The counters stay as they were: the screen keeps showing the session's traffic.
        assertEquals(34000, p.rxBytes());
        assertEquals(1200, p.txBytes());
    }

    @Test
    public void negativeCountersReadAsZero() {
        final Statistics.PeerStats p = XrayStatistics.peerStats(true, -1, -5, 1);
        assertEquals(0, p.rxBytes());
        assertEquals(0, p.txBytes());
    }
}
