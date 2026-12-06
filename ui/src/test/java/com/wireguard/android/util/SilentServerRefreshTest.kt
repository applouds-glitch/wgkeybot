/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.turn.RelaysUnanswered
import com.wireguard.android.turn.ServerSilent
import com.wireguard.android.turn.TurnVkUnreachable
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SilentServerRefreshTest {
    private val gap = SilentServerRefresh.GAP_MS
    private val hour = 60 * 60_000L

    private fun due(
        enabled: Boolean = true,
        hasSession: Boolean = true,
        sinceLastFetchMs: Long = 3 * hour,
        sinceLastTryMs: Long = Long.MAX_VALUE,
    ) = SilentServerRefresh.due(enabled, hasSession, sinceLastFetchMs, sinceLastTryMs)

    /** berlin2, 2026-12-05: relays granted the server permission, nothing came back. */
    @Test
    fun `the server silent behind the relays is what asks for it`() {
        assertTrue(SilentServerRefresh.isServerSilent(ServerSilent("silent", overTcp = true)))
        assertTrue(SilentServerRefresh.isServerSilent(Exception("wrapped", ServerSilent("silent", overTcp = false))))
    }

    /** Relays that did not answer at all, or VK unreachable: the network's, not the server's. */
    @Test
    fun `relays or VK that did not answer do not`() {
        assertFalse(SilentServerRefresh.isServerSilent(RelaysUnanswered("relays", overTcp = false)))
        assertFalse(SilentServerRefresh.isServerSilent(TurnVkUnreachable("vk")))
        assertFalse(SilentServerRefresh.isServerSilent(Exception("plain")))
    }

    @Test
    fun `fetches when the config is older than the gap and nothing was tried`() {
        assertTrue(due())
        assertTrue(due(sinceLastFetchMs = gap))
    }

    /** Never fetched: AuthStore's last refresh time is 0, so the age is the clock itself. */
    @Test
    fun `a config never fetched counts as old`() {
        assertTrue(due(sinceLastFetchMs = System.currentTimeMillis()))
    }

    /** A fetch minutes ago — the schedule's, a manual one, a new version's — already asked the bot. */
    @Test
    fun `not within the gap of the last fetch`() {
        assertFalse(due(sinceLastFetchMs = 0))
        assertFalse(due(sinceLastFetchMs = gap - 1))
    }

    /** A second connect a minute after the first: the bot has not moved anybody since. */
    @Test
    fun `not within the gap of the last try`() {
        assertFalse(due(sinceLastTryMs = 0))
        assertFalse(due(sinceLastTryMs = gap - 1))
        assertTrue(due(sinceLastTryMs = gap))
    }

    @Test
    fun `a clock moved back does not hold it`() {
        assertTrue(due(sinceLastFetchMs = -hour))
        assertTrue(due(sinceLastTryMs = -hour))
    }

    /** The user's switch: off, the app fetches nothing on its own (AutoRefreshPolicy). */
    @Test
    fun `not with automatic refresh off`() {
        assertFalse(due(enabled = false))
    }

    @Test
    fun `not without a session with the API`() {
        assertFalse(due(hasSession = false))
    }
}
