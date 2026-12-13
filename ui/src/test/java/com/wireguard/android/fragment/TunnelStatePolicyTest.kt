/*
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.fragment

import org.junit.Assert.assertEquals
import org.junit.Test

class TunnelStatePolicyTest {
    private val now = 10_000_000L
    private val started = now - 600_000L          // polling for ten minutes
    private val freshHandshake = now - 20_000L    // well inside REJECT_AFTER_TIME
    private val firstSeen = now - 500_000L

    private fun derive(
        lastHandshakeMs: Long = freshHandshake,
        firstHandshakeSeenMs: Long = firstSeen,
        hasNetwork: Boolean = true,
        readyStreams: Int = 10,
        pollingStartedMs: Long = started,
        silentSeconds: Int = 0,
        witness: TunnelStatePolicy.Witness = TunnelStatePolicy.Witness.HANDSHAKE,
    ) = TunnelStatePolicy.derive(now, pollingStartedMs, lastHandshakeMs, firstHandshakeSeenMs, hasNetwork, readyStreams, silentSeconds, witness)

    /**
     * The dark spells of 18.10: Android kept the network up for two minutes while
     * no relay answered over it, and the screen blamed the tunnel. Silent for the
     * threshold, it says the relays do not answer over the network — whatever the
     * streams and the handshake say, which both lag behind it.
     */
    @Test
    fun `relays silent over a network that is up are said so`() {
        val at = TunnelStatePolicy.NETWORK_SILENT_SECONDS
        assertEquals(TunnelState.NetworkSilent, derive(silentSeconds = at))
        assertEquals(TunnelState.NetworkSilent, derive(silentSeconds = at, readyStreams = 0))
        assertEquals(TunnelState.NetworkSilent, derive(silentSeconds = 120, lastHandshakeMs = now - 400_000L))
        // A short stall — a handover, a full queue — is not.
        assertEquals(TunnelState.Connected, derive(silentSeconds = at - 1))
        // No network at all is still just that.
        assertEquals(TunnelState.WaitingForNetwork, derive(silentSeconds = 120, hasNetwork = false))
        // Nor before the first handshake: the connect has its own deadline.
        assertEquals(TunnelState.Connecting, derive(silentSeconds = 120, lastHandshakeMs = 0L, pollingStartedMs = now - 5_000L))
        // Nor without a proxy to ask.
        assertEquals(TunnelState.Connected, derive(silentSeconds = -1))
    }

    @Test
    fun `a healthy session is connected`() {
        assertEquals(TunnelState.Connected, derive())
        // One stream is enough to carry the tunnel.
        assertEquals(TunnelState.Connected, derive(readyStreams = 1))
    }

    /**
     * The point of it: the handshake is still fresh for minutes after the path
     * died, and the screen used to say "Connected" all that time.
     */
    @Test
    fun `no network is said at once and is not called reconnecting`() {
        assertEquals(TunnelState.WaitingForNetwork, derive(hasNetwork = false))
        // Whatever the streams say: they cannot come back without a network.
        assertEquals(TunnelState.WaitingForNetwork, derive(hasNetwork = false, readyStreams = 0))
        // And whatever the handshake says.
        assertEquals(TunnelState.WaitingForNetwork, derive(hasNetwork = false, lastHandshakeMs = now - 400_000L))
    }

    @Test
    fun `no stream up is reconnecting at once with the handshake still fresh`() {
        assertEquals(TunnelState.Reconnecting, derive(readyStreams = 0))
    }

    @Test
    fun `a tunnel that does not run over TURN is judged by its handshake alone`() {
        assertEquals(TunnelState.Connected, derive(readyStreams = -1))
        assertEquals(TunnelState.Reconnecting, derive(readyStreams = -1, lastHandshakeMs = now - 181_000L))
        assertEquals(TunnelState.Connected, derive(readyStreams = -1, lastHandshakeMs = now - 179_000L))
    }

    @Test
    fun `a stale handshake is reconnecting even with every stream up`() {
        assertEquals(TunnelState.Reconnecting, derive(lastHandshakeMs = now - 181_000L))
    }

    /** Before the first handshake the tunnel is connecting, and the connect's own deadline rules. */
    @Test
    fun `the first connect is not read as a lost network or a reconnect`() {
        val justStarted = now - 5_000L
        assertEquals(TunnelState.Connecting, derive(lastHandshakeMs = 0, firstHandshakeSeenMs = 0, pollingStartedMs = justStarted, readyStreams = 0))
        assertEquals(TunnelState.Connecting, derive(lastHandshakeMs = 0, firstHandshakeSeenMs = 0, pollingStartedMs = justStarted, hasNetwork = false))
        assertEquals(TunnelState.Failed, derive(lastHandshakeMs = 0, firstHandshakeSeenMs = 0, pollingStartedMs = now - 31_000L))
    }

    @Test
    fun `the first handshake is shown for a few seconds before connected`() {
        assertEquals(TunnelState.Handshake, derive(firstHandshakeSeenMs = 0))
        assertEquals(TunnelState.Handshake, derive(firstHandshakeSeenMs = now - 4_000L))
        assertEquals(TunnelState.Connected, derive(firstHandshakeSeenMs = now - 5_000L))
    }

    /**
     * 2026-12-11: a VLESS connect's probe had passed, and the screen still said
     * "Handshake…" for 4–5 s, the WireGuard stage timed from Xray's start. The
     * probe is the proof: Connected at the first poll after it, whenever the
     * synthetic handshake was first seen.
     */
    @Test
    fun `a VLESS session is connected as soon as its probe passed`() {
        val passed = TunnelStatePolicy.Witness.PROBE_PASSED
        assertEquals(TunnelState.Connected, derive(firstHandshakeSeenMs = 0, lastHandshakeMs = now, readyStreams = -1, silentSeconds = -1, witness = passed))
        assertEquals(TunnelState.Connected, derive(firstHandshakeSeenMs = now - 1_000L, lastHandshakeMs = now, readyStreams = -1, silentSeconds = -1, witness = passed))
        // Xray not running: no handshake at all, as before.
        assertEquals(TunnelState.Connecting, derive(lastHandshakeMs = 0, firstHandshakeSeenMs = 0, pollingStartedMs = now - 5_000L, witness = passed))
        assertEquals(TunnelState.Failed, derive(lastHandshakeMs = 0, firstHandshakeSeenMs = 0, pollingStartedMs = now - 31_000L, witness = passed))
        // No network is still said first.
        assertEquals(TunnelState.WaitingForNetwork, derive(hasNetwork = false, readyStreams = -1, silentSeconds = -1, witness = passed))
    }

    /** Before the probe passed the synthetic handshake proves nothing: "Handshake…", however long the probe takes. */
    @Test
    fun `a VLESS session waits for its probe, not for a timer`() {
        val pending = TunnelStatePolicy.Witness.PROBE_PENDING
        assertEquals(TunnelState.Handshake, derive(firstHandshakeSeenMs = 0, lastHandshakeMs = now, readyStreams = -1, silentSeconds = -1, witness = pending))
        assertEquals(TunnelState.Handshake, derive(firstHandshakeSeenMs = now - 15_000L, lastHandshakeMs = now, readyStreams = -1, silentSeconds = -1, witness = pending))
    }

    /** The WireGuard path keeps its timed stage: the default witness is the handshake. */
    @Test
    fun `the handshake witness is the stage as it was`() {
        val hs = TunnelStatePolicy.Witness.HANDSHAKE
        assertEquals(TunnelState.Handshake, derive(firstHandshakeSeenMs = now - 4_000L, witness = hs))
        assertEquals(TunnelState.Connected, derive(firstHandshakeSeenMs = now - 5_000L, witness = hs))
    }
}
