/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.XraySubscription.FetchException
import com.wireguard.android.xray.XraySubscription.Kind
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream

class XraySubscriptionTest {
    private val url = "https://panel.example/sub/0123456789abcdef"

    @Test
    fun `the request presents itself as Happ`() {
        assertTrue(XraySubscription.HAPP_USER_AGENT.startsWith("Happ/"))
    }

    @Test
    fun `the body is read up to the cap`() {
        val bytes = ByteArray(100_000) { (it % 251).toByte() }
        assertArrayEquals(bytes, XraySubscription.readCapped(ByteArrayInputStream(bytes), 100_000))
        try {
            XraySubscription.readCapped(ByteArrayInputStream(bytes), 99_999)
            fail("over the cap")
        } catch (e: FetchException) {
            assertEquals(Kind.UNUSABLE, e.kind)
            assertTrue(e.detail, e.detail.contains("larger"))
        }
    }

    @Test
    fun `no device id, no device headers`() {
        assertEquals(emptyMap<String, String>(), XraySubscription.deviceHeaders(null, "15", "Pixel 7"))
    }

    @Test
    fun `a device id sends all four`() {
        assertEquals(
            listOf("x-hwid" to "dev01", "x-device-os" to "Android", "x-ver-os" to "15", "x-device-model" to "Pixel 7"),
            XraySubscription.deviceHeaders("dev01", "15", "Pixel 7").toList(),
        )
    }

    @Test
    fun `header values are made safe`() {
        val h = XraySubscription.deviceHeaders("dev01", "15\r\nx-evil: 1", "Pixel\n7\u0000 Ü")
        assertEquals("15x-evil: 1", h["x-ver-os"])
        assertEquals("Pixel7", h["x-device-model"])
        h.values.forEach { v -> assertTrue(v, v.all { it in ' '..'~' }) }
        // A value left empty drops its header, not the others.
        val empty = XraySubscription.deviceHeaders("dev01", "\r\n", "")
        assertEquals(mapOf("x-hwid" to "dev01", "x-device-os" to "Android"), empty)
    }

    @Test
    fun `the panel's stub is refused`() {
        for (remark in listOf("App not supported", "  app NOT supported ")) {
            try {
                XraySubscription.refuseStub(1, listOf(remark))
                fail("stub taken as a subscription: $remark")
            } catch (e: FetchException) {
                assertEquals(Kind.REFUSED, e.kind)
            }
        }
    }

    @Test
    fun `a real subscription is not the stub`() {
        XraySubscription.refuseStub(1, listOf("Germany"))
        XraySubscription.refuseStub(1, listOf(""))
        // A subscription of several, one of them so named, is taken as it is.
        XraySubscription.refuseStub(3, listOf("Germany", "App not supported", "Finland"))
    }

    @Test
    fun `the device limit is read from the panel's header`() {
        for (value in listOf("true", "TRUE", " true ")) {
            val e = XraySubscription.refusalByHeaders(value, null)!!
            assertEquals(Kind.DEVICE_LIMIT, e.kind)
            assertFalse(e.retryable)
        }
        // Both set: the limit, the one the user can act on.
        assertEquals(Kind.DEVICE_LIMIT, XraySubscription.refusalByHeaders("true", "true")!!.kind)
        assertEquals(Kind.REFUSED, XraySubscription.refusalByHeaders(null, "true")!!.kind)
        assertEquals(Kind.REFUSED, XraySubscription.refusalByHeaders("false", "true")!!.kind)
    }

    @Test
    fun `an answer without the headers is no refusal`() {
        assertNull(XraySubscription.refusalByHeaders(null, null))
        assertNull(XraySubscription.refusalByHeaders("false", "false"))
        assertNull(XraySubscription.refusalByHeaders("", "1"))
    }

    @Test
    fun `the device limit is not answered with the saved copy`() {
        assertFalse(XraySubscription.fallsBackToCopy(Kind.DEVICE_LIMIT))
        for (kind in Kind.entries - Kind.DEVICE_LIMIT) assertTrue(kind.name, XraySubscription.fallsBackToCopy(kind))
    }

    @Test
    fun `only the device limit is shown over a known server list`() {
        assertTrue(XraySubscription.shownOverKnownList(Kind.DEVICE_LIMIT))
        for (kind in Kind.entries - Kind.DEVICE_LIMIT) assertFalse(kind.name, XraySubscription.shownOverKnownList(kind))
    }

    @Test
    fun `every failure has its own text`() {
        assertEquals(Kind.entries.size, Kind.entries.map(XraySubscription::messageRes).toSet().size)
    }

    private fun failure(retryable: Boolean) = FetchException(Kind.UNREACHABLE, "SocketTimeoutException", retryable)

    @Test
    fun `retryable failures are tried again, up to the limit`() {
        var n = 0
        val retried = mutableListOf<Int>()
        assertEquals("body", XraySubscription.withRetries(3, { a, _ -> retried.add(a) }) { if (++n < 3) throw failure(true) else "body" })
        assertEquals(3, n)
        assertEquals(listOf(1, 2), retried)

        n = 0
        try {
            XraySubscription.withRetries(3, { _, _ -> }) { n++; throw failure(true) }
            fail("no answer at all")
        } catch (e: FetchException) {
            assertEquals(Kind.UNREACHABLE, e.kind)
        }
        assertEquals(3, n)
    }

    @Test
    fun `a final answer is not asked again`() {
        var n = 0
        try {
            XraySubscription.withRetries(3, { _, _ -> fail("no retry") }) {
                n++
                throw FetchException(Kind.UNREACHABLE, "HTTP 404")
            }
            fail("404")
        } catch (e: FetchException) {
            assertEquals("HTTP 404", e.detail)
        }
        assertEquals(1, n)
    }

    @Test
    fun `the saved copy belongs to its URL`() {
        val key = XraySubscription.urlKey(url)
        assertEquals(64, key.length)
        // The URL itself is not kept beside the body.
        assertFalse(key.contains("panel.example"))
        val text = XraySubscription.encodeCache(key, 1_700_000_000_000, """[{"remarks":"Alpha"}]""")
        assertFalse(text, text.contains("panel.example"))
        val back = XraySubscription.decodeCache(text, key)!!
        assertEquals(1_700_000_000_000, back.fetchedAtMs)
        assertEquals("""[{"remarks":"Alpha"}]""", back.body)
        // Another URL (the API handed out a new one): no copy.
        val other = XraySubscription.urlKey("https://panel.example/sub/fedcba9876543210")
        assertNotEquals(key, other)
        assertNull(XraySubscription.decodeCache(text, other))
    }

    @Test
    fun `the copy keeps the routing profile beside the body`() {
        val key = XraySubscription.urlKey(url)
        val profile = HappRoutingProfile.fromJson("""{"Name": "Bypass RU", "DirectSites": ["geosite:category-ru"]}""")!!
        val text = XraySubscription.encodeCache(key, 1, """[{"remarks":"Alpha"}]""", profile.toJson())
        val back = XraySubscription.decodeCache(text, key)!!
        assertEquals(profile, back.profile)
        // Without one, and a copy saved before the profile existed: none.
        assertNull(XraySubscription.decodeCache(XraySubscription.encodeCache(key, 1, "[]"), key)!!.profile)
        assertNull(XraySubscription.decodeCache("""{"url":"$key","fetched_at":1,"body":"[]"}""", key)!!.profile)
        // A stored value that no longer parses is no profile, and no broken copy.
        val odd = XraySubscription.decodeCache(XraySubscription.encodeCache(key, 1, "[]", "{"), key)!!
        assertNull(odd.profile)
        assertEquals("[]", odd.body)
    }

    @Test
    fun `a broken copy is no copy`() {
        val key = XraySubscription.urlKey(url)
        assertNull(XraySubscription.decodeCache("", key))
        assertNull(XraySubscription.decodeCache("not json", key))
        assertNull(XraySubscription.decodeCache("""{"url":"$key","fetched_at":1}""", key))
        assertNull(XraySubscription.decodeCache("""{"url":"$key","fetched_at":1,"body":""}""", key))
    }
}
