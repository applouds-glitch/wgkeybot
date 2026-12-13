/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

/**
 * Where a VLESS connect takes its subscription from: the saved copy at once,
 * with no network before the tunnel is up, or — with no copy — the panel
 * first (bounded by [XraySubscription]'s attempts). Pure, so the JVM test
 * pins it.
 *
 * WHY (2026-12-11, the user: "почему vless так долго подключается?"; three
 * connects in a row on the Pixel over Wi-Fi, tap → "Connected"): the panel's
 * host drops connections now and then, and two of the three connects waited
 * for it — 3 × 4 s of timeouts before falling back to the saved copy anyway
 * (18 s), and one 4 s timeout (11 s) — against 5 s when it answered at once.
 * Asking first bought nothing but the wait: the copy is what the slow connect
 * ran on.
 *
 * The owner's rules of 2026-12-13 (as iOS, Vless.decide): the subscription
 * is fetched only after a connect that ran on a copy at least a day old
 * ([refreshAfterConnect], through the tunnel, for the next connect), by the
 * refresh button, and when there is no copy (a connect, the server row,
 * choosing VLESS, [XrayConnect.fetchIfMissing]). So a connect asks the panel
 * first only with no saved copy for this URL — not for an old copy, one whose
 * last connect failed, or one dated in the future, as before that day.
 */
object ConnectSource {
    /**
     * A connect on a copy at least this old fetches the fresh one after it,
     * through the tunnel: a day (2026-12-13, the user; 5 min before), so the
     * panel is asked once a day, not after every connect.
     */
    const val REFRESH_MIN_AGE_MS = 24 * 60 * 60 * 1000L

    enum class Way {
        /** The saved copy, at once; the fresh one after the connect if it is old. */
        SAVED_NOW,

        /** No saved copy: the panel first. */
        FETCH_FIRST,
    }

    /** The way for a connect. [savedAtMs]: when the saved copy for the URL was fetched, null without one. */
    fun decide(savedAtMs: Long?): Way = if (savedAtMs == null) Way.FETCH_FIRST else Way.SAVED_NOW

    /**
     * Whether a connect that ran on the saved copy fetched at [savedAtMs]
     * fetches the fresh one once it is up: unless the copy is younger than
     * [REFRESH_MIN_AGE_MS]. A copy dated in the future is fetched again (its
     * age is unknown). A connect that got a fresh copy has nothing to fetch.
     */
    fun refreshAfterConnect(savedAtMs: Long, nowMs: Long): Boolean {
        val age = nowMs - savedAtMs
        return age < 0 || age >= REFRESH_MIN_AGE_MS
    }
}
