/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.turn.ServerSilent

/**
 * When a connect the server did not answer fetches the config ahead of its
 * 12-hour schedule ([AutoRefreshPolicy]).
 *
 * From 2026-12-04 19:24 UTC Russian networks carried nothing to berlin and
 * berlin2: every connect of their 108 users ended with VK's relays granting the
 * server permission and nothing coming back through them ([ServerSilent]). No
 * stream count, transport or credential gets through to a server that nothing
 * reaches; what can is another server, and that comes from the bot, which may
 * have moved the user to one while the app still holds the old config for up
 * to 12 hours. So such a connect asks the API for the config at once, off the
 * tunnel that is down (direct, then the mirror, then the DNS tunnel), and a
 * new one is applied and connected with in place of the failed attempt (asked
 * for by the user on 2026-12-06).
 *
 * Not again within [GAP_MS] of the last fetch, whatever asked for it, or of
 * the last try of this one: the bot does not move users every minute, and a
 * fetch that gets no answer takes up to a minute through the DNS tunnel. The
 * user's switch governs this too: off, the app fetches nothing on its own.
 *
 * Pure, so that JVM tests pin it.
 */
internal object SilentServerRefresh {
    const val GAP_MS = 10 * 60_000L

    /** Whether [e], a failed connect, is the server silent behind relays that answered. */
    fun isServerSilent(e: Throwable): Boolean = generateSequence(e) { it.cause }.any { it is ServerSilent }

    /**
     * [sinceLastFetchMs] is the time since the config was last fetched
     * successfully, for any reason; [sinceLastTryMs] since this refresh was
     * last tried, Long.MAX_VALUE if never. A negative time (the clock moved
     * back) does not hold the fetch back.
     */
    fun due(enabled: Boolean, hasSession: Boolean, sinceLastFetchMs: Long, sinceLastTryMs: Long): Boolean =
        enabled && hasSession && sinceLastFetchMs !in 0 until GAP_MS && sinceLastTryMs !in 0 until GAP_MS
}
