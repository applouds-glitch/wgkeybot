/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.XrayRouting.Change
import com.wireguard.android.xray.XrayRouting.Wait
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors

class XrayRoutingTest {
    private val profileJson = JSONObject()
        .put("Name", "Bypass RU")
        .put("Geoipurl", "https://cdn.panel.example/geoip.dat")
        .put("Geositeurl", "https://cdn.panel.example/geosite.dat")
        .put("LastUpdated", 1765400000)
        .put("DirectSites", JSONArray(listOf("geosite:category-ru")))
        .put("DirectIp", JSONArray(listOf("geoip:private")))
        .toString()

    private val profile = HappRoutingProfile.fromJson(profileJson)!!

    private fun header(json: String) = "happ://routing/add/" + Base64.getEncoder().encodeToString(json.toByteArray())

    // ---- the header ----

    @Test
    fun `a profile in the header is kept, in canonical form`() {
        val a = XrayRouting.afterFetch(header(profileJson), null)
        assertEquals(Change.SET, a.change)
        assertEquals(profile.toJson(), a.profileJson)
        // The same again.
        assertEquals(Change.SAME, XrayRouting.afterFetch(header(profileJson), a.profileJson).change)
        // A changed one replaces it.
        val newer = JSONObject(profileJson).put("LastUpdated", 1765500000).toString()
        val b = XrayRouting.afterFetch(header(newer), a.profileJson)
        assertEquals(Change.SET, b.change)
        assertEquals(1765500000L, HappRoutingProfile.fromJson(b.profileJson)!!.lastUpdated)
    }

    @Test
    fun `no header drops the saved profile`() {
        for (h in listOf(null, "", "  ")) {
            val a = XrayRouting.afterFetch(h, profile.toJson())
            assertEquals(Change.DROPPED, a.change)
            assertNull(a.profileJson)
            assertEquals(Change.NONE, XrayRouting.afterFetch(h, null).change)
        }
    }

    @Test
    fun `the spare address saying nothing keeps the saved profile`() {
        for (h in listOf(null, "", "  ")) {
            val a = XrayRouting.afterFetch(h, profile.toJson(), fromSpare = true)
            assertEquals(Change.SAME, a.change)
            assertEquals(profile.toJson(), a.profileJson)
            assertEquals(Change.NONE, XrayRouting.afterFetch(h, null, fromSpare = true).change)
        }
        // What the spare does say counts as the panel's word.
        assertEquals(Change.OFF, XrayRouting.afterFetch("happ://routing/off", profile.toJson(), fromSpare = true).change)
        val newer = JSONObject(profileJson).put("LastUpdated", 1765500000).toString()
        assertEquals(Change.SET, XrayRouting.afterFetch(header(newer), profile.toJson(), fromSpare = true).change)
    }

    @Test
    fun `routing off drops it`() {
        val a = XrayRouting.afterFetch("happ://routing/off", profile.toJson())
        assertEquals(Change.OFF, a.change)
        assertNull(a.profileJson)
    }

    @Test
    fun `an unreadable header keeps what was saved`() {
        for (h in listOf("happ://routing/add/!!!", "vless://abc", "happ://routing/add/" + Base64.getEncoder().encodeToString("[1]".toByteArray()))) {
            val a = XrayRouting.afterFetch(h, profile.toJson())
            assertEquals(h, Change.UNREADABLE, a.change)
            assertEquals(profile.toJson(), a.profileJson)
            val none = XrayRouting.afterFetch(h, null)
            assertEquals(Change.UNREADABLE, none.change)
            assertNull(none.profileJson)
        }
        // A saved value that is no profile any more counts as none.
        assertNull(XrayRouting.afterFetch("happ://routing/add/!!!", "{").profileJson)
    }

    @Test
    fun `the log line carries the summary, never an entry or a URL`() {
        for (a in listOf(
            XrayRouting.afterFetch(header(profileJson), null),
            XrayRouting.afterFetch(header(profileJson), profile.toJson()),
            XrayRouting.afterFetch("happ://routing/add/!!!", profile.toJson()),
            XrayRouting.afterFetch(null, profile.toJson()),
        )) {
            val line = XrayRouting.describe(a)
            for (secret in listOf("category-ru", "panel.example", "https"))
                assertFalse(line, line.contains(secret))
        }
        assertTrue(XrayRouting.describe(XrayRouting.afterFetch(header(profileJson), null)).contains("Bypass RU"))
    }

    // ---- refusal ----

    @Test
    fun `the refusal key follows the subscription and the profile`() {
        val url = XraySubscription.urlKey("https://panel.example/sub/1")
        val k = XrayRouting.key(url, profile)
        assertEquals(64, k.length)
        assertEquals(k, XrayRouting.key(url, HappRoutingProfile.fromJson(profile.toJson())!!))
        assertNotEquals(k, XrayRouting.key(url, profile.copy(lastUpdated = 1765500000)))
        assertNotEquals(k, XrayRouting.key(url, profile.copy(geositeUrl = "https://cdn.panel.example/v2/geosite.dat")))
        assertNotEquals(k, XrayRouting.key(url, profile.copy(directSites = listOf("geosite:ru"))))
        assertNotEquals(k, XrayRouting.key(XraySubscription.urlKey("https://panel.example/sub/2"), profile))
        // xrayfakedns: the same key when it agrees with the profile, another when it does not.
        assertEquals(k, XrayRouting.key(url, profile, profile.fakeDns))
        assertNotEquals(k, XrayRouting.key(url, profile, !profile.fakeDns))
    }

    @Test
    fun `the codes a cut holds - the profile's and the subscription's own`() {
        val body = """[{"routing": {"rules": [{"ip": ["geoip:ru"], "outboundTag": "direct"}]}}]"""
        val wanted = XrayRouting.wantedCodes(profile, body)
        for ((file, codes) in profile.geoCodes()) assertTrue(file, wanted[file]!!.containsAll(codes))
        assertTrue(wanted["geoip.dat"]!!.contains("RU"))
        assertEquals(profile.geoCodes(), XrayRouting.wantedCodes(profile, null))
    }

    // ---- the bounded wait ----

    @Test
    fun `the wait ends with the sync`() {
        val f = CompletableFuture.completedFuture(Unit)
        assertEquals(Wait.DONE, XrayRouting.awaitBounded(f, 1_000, 10) { false })
        val failed = CompletableFuture<Unit>().apply { completeExceptionally(IllegalStateException()) }
        assertEquals(Wait.DONE, XrayRouting.awaitBounded(failed, 1_000, 10) { false })
    }

    @Test
    fun `the wait is bounded and gives way to a queued stop`() {
        val never = CompletableFuture<Unit>()
        val t0 = System.nanoTime()
        assertEquals(Wait.TIMED_OUT, XrayRouting.awaitBounded(never, 150, 20) { false })
        assertTrue((System.nanoTime() - t0) / 1_000_000 in 140..2_000)
        // A stop already queued: no wait at all.
        val t1 = System.nanoTime()
        assertEquals(Wait.ABORTED, XrayRouting.awaitBounded(never, 10_000, 20) { true })
        assertTrue((System.nanoTime() - t1) / 1_000_000 < 1_000)
        // A stop queued during the wait ends it within a slice.
        val stopAt = System.nanoTime() + 100_000_000
        val t2 = System.nanoTime()
        assertEquals(Wait.ABORTED, XrayRouting.awaitBounded(never, 10_000, 20) { System.nanoTime() > stopAt })
        assertTrue((System.nanoTime() - t2) / 1_000_000 < 2_000)
        assertFalse("the sync is not cancelled", never.isCancelled)
    }

    @Test
    fun `a sync finishing during the wait ends it`() {
        val pool = Executors.newSingleThreadExecutor()
        try {
            val f = pool.submit { Thread.sleep(100) }
            assertEquals(Wait.DONE, XrayRouting.awaitBounded(f, 10_000, 20) { false })
        } finally {
            pool.shutdownNow()
        }
    }
}
