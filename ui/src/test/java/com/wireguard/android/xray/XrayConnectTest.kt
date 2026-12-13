/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException

class XrayConnectTest {
    private val url = "https://panel.example/sub/0123456789abcdef"

    @Test
    fun `the plan fetches the API's URL unless a debug source stands in`() {
        val api = XrayConnect.Plan(XrayOverrides.NONE, url)
        assertEquals(url, api.url)
        assertEquals("API", api.sourceName)
        val debugUrl = "https://panel.example/sub/bench"
        val debug = XrayConnect.Plan(XrayOverrides(source = XrayOverrides.Source.Url(debugUrl)), url)
        assertEquals(debugUrl, debug.url)
        assertEquals("debug xraysub", debug.sourceName)
        // A file has no URL to fetch; neither has no source at all.
        assertEquals("debug xrayfile", XrayConnect.Plan(XrayOverrides(source = XrayOverrides.Source.AppFile("sub.json")), null).sourceName)
        assertNull(XrayConnect.Plan(XrayOverrides.NONE, null).url)
    }

    @Test
    fun `the plan never prints a URL`() {
        val text = XrayConnect.Plan(XrayOverrides(source = XrayOverrides.Source.Url("$url/bench")), url).toString()
        assertFalse(text, text.contains("panel.example"))
        assertFalse(text, text.contains("0123456789abcdef"))
    }

    @Test
    fun `no overrides are the defaults`() {
        val o = XrayOverrides.NONE
        assertNull(o.source)
        assertNull(o.index)
        assertNull(o.userAgent)
        assertNull(o.hwid)
        assertEquals(XrayOverrides.DEFAULT_MTU, o.mtu)
        assertEquals(XrayOverrides.DEFAULT_DNS, o.dns)
        assertFalse(o.ipv6)
    }

    /** A clock that each attempt moves forward by [step] ms. */
    private class Clock(val step: Long) {
        var t = 1_000L
        fun now() = t
    }

    private fun loop(
        clock: Clock,
        aborted: () -> Boolean = { false },
        up: () -> Boolean = { true },
        attempt: (Long) -> Int,
    ) = runBlocking {
        XrayConnect.probeLoop(20_000, 0, aborted, { up() }, clock::now) { timeout ->
            clock.t += clock.step
            attempt(timeout)
        }
    }

    @Test
    fun `the first answer ends it`() {
        val clock = Clock(150)
        val r = loop(clock) { 204 }
        assertEquals(XrayConnect.Probe.Ok(204, 150), r)
        // A redirect is an answer from the other side too.
        assertTrue(loop(Clock(1)) { 302 } is XrayConnect.Probe.Ok)
    }

    @Test
    fun `failures are retried until an answer`() {
        var n = 0
        val r = loop(Clock(1_000)) { if (++n < 4) throw SocketTimeoutException("secret.example") else 200 }
        assertEquals(XrayConnect.Probe.Ok(200, 4_000), r)
    }

    @Test
    fun `nothing within the deadline fails with the last problem, never a message`() {
        var timeouts = mutableListOf<Long>()
        val r = loop(Clock(5_000)) { timeout ->
            timeouts.add(timeout)
            throw IOException("https://panel.example/sub/secret")
        }
        assertEquals(XrayConnect.Probe.Failed("IOException after 4 attempt(s)"), r)
        assertEquals(listOf(5_000L, 5_000L, 5_000L, 5_000L), timeouts)
        assertEquals(XrayConnect.Probe.Failed("HTTP 503 after 1 attempt(s)"), loop(Clock(30_000)) { 503 })
    }

    @Test
    fun `the last attempt gets what is left`() {
        val timeouts = mutableListOf<Long>()
        loop(Clock(6_000)) { timeout -> timeouts.add(timeout); 500 }
        assertEquals(listOf(5_000L, 5_000L, 5_000L, 2_000L), timeouts)
    }

    @Test
    fun `a queued stop or a tunnel gone ends it at once`() {
        assertEquals(XrayConnect.Probe.Aborted, loop(Clock(1), aborted = { true }) { fail("no attempt"); 0 })
        assertEquals(XrayConnect.Probe.Down, loop(Clock(1), up = { false }) { fail("no attempt"); 0 })
        var n = 0
        assertEquals(XrayConnect.Probe.Aborted, loop(Clock(1), aborted = { n >= 2 }) { n++; 500 })
    }

    // ---- the routing profile on the chosen server ----

    // With the byte-order mark some panels put first; native strips it too.
    private val body = "\uFEFF" + """
        [
          {"remarks": "Alpha", "outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
           "routing": {"rules": [{"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"}]}},
          {"remarks": "Beta", "outbounds": [{"tag": "proxy", "protocol": "vless"}]}
        ]
    """

    @Test
    fun `the chosen server's config is picked as native counts them`() {
        assertEquals("Alpha", XrayConnect.serverConfig(body, 0)!!.getString("remarks"))
        assertEquals("Beta", XrayConnect.serverConfig(body, 1)!!.getString("remarks"))
        assertNull(XrayConnect.serverConfig(body, 2))
        assertNull(XrayConnect.serverConfig(body, -1))
        // One config object is index 0, as in native.
        val one = """{"remarks": "Solo", "outbounds": []}"""
        assertEquals("Solo", XrayConnect.serverConfig(one, 0)!!.getString("remarks"))
        assertNull(XrayConnect.serverConfig(one, 1))
        for (bad in listOf("", "vless://abc", "[1, 2]", "{broken"))
            assertNull(bad, XrayConnect.serverConfig(bad, 0))
    }

    @Test
    fun `the profile goes on the chosen server only, the body untouched`() {
        val profile = HappRoutingProfile.fromJson(
            """{"Name": "Bypass RU", "RemoteDNSType": "DoU", "RemoteDNSIP": "8.8.8.8",
                "DirectSites": ["geosite:category-ru"], "ProxySites": ["domain:blocked.example"]}""",
        )!!
        val server = XrayConnect.serverConfig(body, 1)!!
        val applied = HappRouting.applyWithFiles(server, profile, presentFiles = emptySet())
        assertEquals(setOf("geosite.dat"), applied.droppedFiles)
        assertTrue(applied.stillMissing.isEmpty())
        assertEquals("Beta", applied.config.getString("remarks"))
        val rules = applied.config.getJSONObject("routing").getJSONArray("rules")
        assertEquals(JSONArray(listOf("domain:blocked.example")).toString(), rules.getJSONObject(1).getJSONArray("domain").toString())
        // What goes to native: one config, as an array.
        val wrapped = JSONArray().put(applied.config).toString()
        assertEquals("Beta", JSONArray(wrapped).getJSONObject(0).getString("remarks"))
        // The server picked again from the body has no profile in it.
        assertFalse(XrayConnect.serverConfig(body, 1)!!.has("dns"))
        assertTrue(JSONObject(applied.config.toString()).has("dns"))
    }
}
