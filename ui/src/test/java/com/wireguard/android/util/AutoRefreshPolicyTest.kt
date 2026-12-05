/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.util.AutoRefreshPolicy.Due
import org.junit.Assert.assertEquals
import org.junit.Test

class AutoRefreshPolicyTest {
    private val hour = 60 * 60 * 1000L

    private fun due(
        enabled: Boolean = true,
        fetchedByVersion: Int? = 20900,
        currentVersion: Int = 20900,
        newVersionTried: Boolean = false,
        sinceLastMs: Long = hour,
        connected: Boolean = false,
    ) = AutoRefreshPolicy.due(enabled, fetchedByVersion, currentVersion, newVersionTried, sinceLastMs, connected)

    @Test
    fun `a new version fetches at once, connected or not`() {
        assertEquals(Due.NEW_VERSION, due(fetchedByVersion = 20800, connected = false))
        assertEquals(Due.NEW_VERSION, due(fetchedByVersion = 20800, connected = true))
    }

    /** The config was fetched minutes before the update: the new version still fetches its own. */
    @Test
    fun `a new version does not wait for the 12 hours`() {
        assertEquals(Due.NEW_VERSION, due(fetchedByVersion = 20800, sinceLastMs = 0))
    }

    /** Every install updated to this rule from a version that kept no record. */
    @Test
    fun `no record of the fetching version counts as new`() {
        assertEquals(Due.NEW_VERSION, due(fetchedByVersion = null))
    }

    @Test
    fun `a version that fetched already does not again`() {
        assertEquals(Due.NO, due(fetchedByVersion = 20900, sinceLastMs = 0))
    }

    /** A fetch that got no answer takes up to a minute: not again at every return to the screen. */
    @Test
    fun `the new version's fetch is tried once per process`() {
        assertEquals(Due.NO, due(fetchedByVersion = 20800, newVersionTried = true))
    }

    @Test
    fun `once tried, the 12 hours rule takes over`() {
        assertEquals(Due.WHEN_CONNECTED, due(fetchedByVersion = 20800, newVersionTried = true, sinceLastMs = 13 * hour))
        assertEquals(
            Due.NOW,
            due(fetchedByVersion = 20800, newVersionTried = true, sinceLastMs = 13 * hour, connected = true),
        )
    }

    @Test
    fun `an older version installed over a newer one fetches too`() {
        assertEquals(Due.NEW_VERSION, due(fetchedByVersion = 21000, currentVersion = 20900))
    }

    @Test
    fun `the switch off fetches nothing, a new version neither`() {
        assertEquals(Due.NO, due(enabled = false, fetchedByVersion = 20800))
        assertEquals(Due.NO, due(enabled = false, fetchedByVersion = null))
        assertEquals(Due.NO, due(enabled = false, sinceLastMs = 13 * hour, connected = true))
    }

    @Test
    fun `after 12 hours it fetches through the tunnel`() {
        assertEquals(Due.NOW, due(sinceLastMs = 12 * hour, connected = true))
        assertEquals(Due.WHEN_CONNECTED, due(sinceLastMs = 12 * hour, connected = false))
    }

    @Test
    fun `before 12 hours it does not`() {
        assertEquals(Due.NO, due(sinceLastMs = 12 * hour - 1, connected = true))
    }

    /** A clock set back makes the last refresh look like the future. */
    @Test
    fun `a refresh dated ahead of the clock is not due`() {
        assertEquals(Due.NO, due(sinceLastMs = -5 * hour, connected = true))
    }
}
