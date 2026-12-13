/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.backend;

import com.wireguard.util.NonNullForAll;

/**
 * How an Xray tunnel's status ({@link TurnBackend#wgXrayStatus}) is shown to
 * the rest of the app as WireGuard peer statistics. Pure, so a JVM test pins it.
 * <p>
 * PROTOTYPE SHORTCUT. There is no WireGuard handshake in this mode, yet the
 * app's notion of a live tunnel is one: the state tracker turns Connected on a
 * non-zero handshake, and the handshake watchdog tears down a tunnel whose
 * handshake stays 0 or goes stale. So the handshake reported here is "now" for
 * as long as the native Xray instance says it is running, and 0 once it is not.
 * That says the instance lives, not that the server answers; a real liveness
 * signal for this mode (a periodic probe through the tunnel, say) is future work.
 */
@NonNullForAll
final class XrayStatistics {
    private XrayStatistics() {
    }

    /**
     * The one peer entry an Xray tunnel reports: rx is what came down from the
     * server, tx what went up, and the handshake as described above.
     */
    static Statistics.PeerStats peerStats(final boolean running, final long upBytes,
                                          final long downBytes, final long nowMillis) {
        return new Statistics.PeerStats(Math.max(0, downBytes), Math.max(0, upBytes), running ? nowMillis : 0);
    }
}
