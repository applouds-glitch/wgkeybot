/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.SubscriptionFallback.Change
import com.wireguard.android.xray.XraySubscription.FetchException
import com.wireguard.android.xray.XraySubscription.Kind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class SubscriptionFallbackTest {
    private val primary = "https://panel.example/sub/0123456789abcdef"
    private val spare = "https://spare.example/sub/0123456789abcdef"

    // ---- the header ----

    @Test
    fun `an https address is taken, without what follows the hash`() {
        assertEquals(spare, SubscriptionFallback.parse(spare, primary))
        assertEquals(spare, SubscriptionFallback.parse("  $spare  ", primary))
        // Happ's own options for the request ride after '#'; no server sees them.
        assertEquals(spare, SubscriptionFallback.parse("$spare#eyJmcmFnbWVudCI6MX0", primary))
    }

    @Test
    fun `anything else is no address`() {
        for (h in listOf(
            null, "", "   ", "#only-options",
            "http://spare.example/sub", "spare.example/sub", "ftp://spare.example/x", "https://",
            "https://spare.example/a b", "https://spare.example/\r\nx-evil: 1",
            "https://spare.example/" + "a".repeat(2100),
        )) assertNull(h, SubscriptionFallback.parse(h, primary))
        // The subscription's own address is no spare.
        assertNull(SubscriptionFallback.parse(primary, primary))
    }

    @Test
    fun `the panel's own answer is the source of truth`() {
        val set = SubscriptionFallback.afterFetch(spare, null, primary, fromSpare = false)
        assertEquals(spare, set.address)
        assertEquals(Change.SET, set.change)
        assertEquals(Change.SAME, SubscriptionFallback.afterFetch(spare, spare, primary, fromSpare = false).change)
        val other = "https://other.example/sub/1"
        assertEquals(other, SubscriptionFallback.afterFetch(other, spare, primary, fromSpare = false).address)
        // No header any more: dropped.
        for (h in listOf(null, "", " ")) {
            val dropped = SubscriptionFallback.afterFetch(h, spare, primary, fromSpare = false)
            assertNull(dropped.address)
            assertEquals(Change.DROPPED, dropped.change)
            assertEquals(Change.NONE, SubscriptionFallback.afterFetch(h, null, primary, fromSpare = false).change)
        }
    }

    @Test
    fun `a header that is no address keeps the saved one`() {
        val a = SubscriptionFallback.afterFetch("http://spare.example/x", spare, primary, fromSpare = false)
        assertEquals(spare, a.address)
        assertEquals(Change.UNREADABLE, a.change)
        assertNull(SubscriptionFallback.afterFetch("nonsense", null, primary, fromSpare = false).address)
    }

    @Test
    fun `the spare saying nothing keeps it`() {
        val a = SubscriptionFallback.afterFetch(null, spare, primary, fromSpare = true)
        assertEquals(spare, a.address)
        assertEquals(Change.SAME, a.change)
        // What it does say counts.
        val other = "https://other.example/sub/1"
        assertEquals(other, SubscriptionFallback.afterFetch(other, spare, primary, fromSpare = true).address)
    }

    @Test
    fun `the log line never carries the address`() {
        for (h in listOf(spare, null, "http://x")) for (kept in listOf(spare, null)) for (fromSpare in listOf(true, false)) {
            val line = SubscriptionFallback.describe(SubscriptionFallback.afterFetch(h, kept, primary, fromSpare))
            assertFalse(line, line.contains("example"))
        }
    }

    // ---- the order ----

    private fun failure(kind: Kind) = FetchException(kind, "detail of $kind")

    @Test
    fun `the panel's own answer needs no spare`() {
        var asked = false
        val got = SubscriptionFallback.fetch({ "own" }, { asked = true; "spare" }, { fail("no switch") })
        assertEquals("own" to false, got)
        assertFalse(asked)
    }

    @Test
    fun `no answer or nothing usable goes to the spare`() {
        for (kind in listOf(Kind.UNREACHABLE, Kind.UNUSABLE)) {
            var heard: FetchException? = null
            val got = SubscriptionFallback.fetch({ throw failure(kind) }, { "spare" }, { heard = it })
            assertEquals("spare" to true, got)
            assertEquals(kind, heard!!.kind)
        }
    }

    @Test
    fun `a refusal does not go to the spare`() {
        for (kind in listOf(Kind.REFUSED, Kind.DEVICE_LIMIT)) {
            val own = failure(kind)
            try {
                SubscriptionFallback.fetch<String>({ throw own }, { fail("asked the spare"); "" }, { fail("no switch") })
                fail("no failure")
            } catch (e: FetchException) {
                assertSame(own, e)
            }
        }
        assertTrue(Kind.entries.filter(SubscriptionFallback::triesAfter).toSet() == setOf(Kind.UNREACHABLE, Kind.UNUSABLE))
    }

    @Test
    fun `without a spare the panel's failure stands`() {
        val own = failure(Kind.UNREACHABLE)
        try {
            SubscriptionFallback.fetch<String>({ throw own }, null, { fail("no switch") })
            fail("no failure")
        } catch (e: FetchException) {
            assertSame(own, e)
        }
    }

    @Test
    fun `both failing throw the panel's failure, unless the spare refused the device`() {
        val own = failure(Kind.UNREACHABLE)
        for (kind in listOf(Kind.UNREACHABLE, Kind.UNUSABLE)) {
            try {
                SubscriptionFallback.fetch<String>({ throw own }, { throw failure(kind) }, {})
                fail("no failure")
            } catch (e: FetchException) {
                assertSame(own, e)
            }
        }
        for (kind in listOf(Kind.REFUSED, Kind.DEVICE_LIMIT)) {
            try {
                SubscriptionFallback.fetch<String>({ throw own }, { throw failure(kind) }, {})
                fail("no failure")
            } catch (e: FetchException) {
                assertEquals(kind, e.kind)
            }
        }
    }

    // ---- the copy ----

    @Test
    fun `the spare address is kept with the copy and goes with it`() {
        val key = XraySubscription.urlKey(primary)
        val text = XraySubscription.encodeCache(key, 1_000, "[{}]", null, spare)
        assertEquals(spare, XraySubscription.decodeCache(text, key)!!.fallback)
        // Another subscription's copy brings no spare address along.
        assertNull(XraySubscription.decodeCache(text, XraySubscription.urlKey(spare)))
        // A copy from before has none.
        assertNull(XraySubscription.decodeCache(XraySubscription.encodeCache(key, 1_000, "[{}]"), key)!!.fallback)
    }
}
