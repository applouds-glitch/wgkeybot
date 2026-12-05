/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

/**
 * When the main screen fetches the config without being asked.
 *
 * Every 12 hours ([INTERVAL_MS]), through our tunnel: off it the API's address
 * may be out of reach (a DPI block), so a refresh that comes due while
 * disconnected waits for Connected.
 *
 * And once for every new version of the app, at its first launch, whatever the
 * tunnel's state (the user's call, 2026-12-05): a new version then runs with the
 * server's current config, not with the one an older version fetched up to
 * 12 hours ago, and the server learns its version (X-App-Version) without
 * waiting for that and a connect. The API's mirror and the DNS tunnel stand
 * behind the direct request, so a fetch off the tunnel usually gets through;
 * when it does not, the caller tries it again through the tunnel once that is
 * up, and the next launch tries again until a fetch succeeds. Once per process,
 * not at every return to the screen: a fetch that gets no answer takes up to a
 * minute.
 *
 * The user's switch governs both: off, the app fetches nothing on its own.
 */
internal object AutoRefreshPolicy {
    const val INTERVAL_MS = 12 * 60 * 60 * 1000L

    enum class Due {
        NO,

        /** This version has not fetched the config yet: fetch it now, whatever the tunnel's state. */
        NEW_VERSION,

        /** The 12 hours are up and the tunnel is connected: fetch it now, through the tunnel. */
        NOW,

        /** The 12 hours are up, but not through the tunnel yet: fetch it once Connected. */
        WHEN_CONNECTED,
    }

    /**
     * [fetchedByVersion] is the version code of the app that fetched the config
     * last, null when none was recorded (versions before this rule kept none);
     * [newVersionTried] says the fetch for [currentVersion] was already tried in
     * this process.
     */
    fun due(
        enabled: Boolean,
        fetchedByVersion: Int?,
        currentVersion: Int,
        newVersionTried: Boolean,
        sinceLastMs: Long,
        connected: Boolean,
    ): Due = when {
        !enabled -> Due.NO
        fetchedByVersion != currentVersion && !newVersionTried -> Due.NEW_VERSION
        sinceLastMs < INTERVAL_MS -> Due.NO
        connected -> Due.NOW
        else -> Due.WHEN_CONNECTED
    }
}
