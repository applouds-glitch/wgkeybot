/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.ConnectSource.Way
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectSourceTest {
    private val now = 1_800_000_000_000L
    private val minute = 60_000L
    private val hour = 60 * minute

    /**
     * 2026-12-11: the panel's host dropped connections, and connects waited
     * 4–12 s for timeouts before running on the saved copy anyway. 2026-12-13,
     * the owner: any saved copy runs at once — old, dated ahead, or one whose
     * last connect failed; the fresh one comes after the connect or by the button.
     */
    @Test
    fun `any saved copy runs at once`() {
        assertEquals(Way.SAVED_NOW, ConnectSource.decide(now - 10 * minute))
        assertEquals(Way.SAVED_NOW, ConnectSource.decide(now))
        assertEquals(Way.SAVED_NOW, ConnectSource.decide(now - 30 * 24 * hour))
        assertEquals(Way.SAVED_NOW, ConnectSource.decide(now + 2 * hour))
    }

    @Test
    fun `with no saved copy the panel is asked first`() {
        assertEquals(Way.FETCH_FIRST, ConnectSource.decide(null))
    }

    @Test
    fun `the copy is fetched again after the connect only once it is a day old`() {
        assertFalse(ConnectSource.refreshAfterConnect(now, now))
        assertFalse(ConnectSource.refreshAfterConnect(now - 3 * hour, now))
        assertFalse(ConnectSource.refreshAfterConnect(now - ConnectSource.REFRESH_MIN_AGE_MS + 1, now))
        assertTrue(ConnectSource.refreshAfterConnect(now - ConnectSource.REFRESH_MIN_AGE_MS, now))
        assertTrue(ConnectSource.refreshAfterConnect(now - 25 * hour, now))
        // Dated in the future: its age is unknown.
        assertTrue(ConnectSource.refreshAfterConnect(now + minute, now))
    }

    /** Plain preferences keep the id: it names the copy, never the URL. */
    @Test
    fun `a copy's id says nothing of the URL and changes with the copy`() {
        val url = "https://panel.example/sub/0123456789abcdef"
        val id = XrayConnect.copyId(url, now)
        assertFalse(id, id.contains("panel.example"))
        assertFalse(id, id.contains("0123456789abcdef"))
        assertEquals(64, id.length)
        assertEquals(id, XrayConnect.copyId(url, now))
        assertNotEquals(id, XrayConnect.copyId(url, now + 1))
        assertNotEquals(id, XrayConnect.copyId("https://panel.example/sub/fedcba9876543210", now))
    }
}
