/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class XrayOverridesTest {
    private val url = "https://panel.example/sub/0123456789abcdef"

    private fun parse(vararg lines: String) = XrayOverrides.parse(lines.toList())

    @Test
    fun `no xray key, no overrides`() {
        assertNull(parse())
        assertNull(parse("streams=20", "api=mirror", "icon=newyear"))
        // A commented-out line is another key.
        assertNull(parse("#xraysub=$url"))
    }

    @Test
    fun `knobs without a source apply to the API's subscription`() {
        val o = parse("xrayidx=1", "xraymtu=1400", "xrayv6=1")!!
        assertNull(o.source)
        assertEquals(1, o.index)
        assertEquals(1400, o.mtu)
        assertTrue(o.ipv6)
    }

    @Test
    fun `defaults with only the subscription`() {
        val o = parse("xraysub = $url ")!!
        assertEquals(XrayOverrides.Source.Url(url), o.source)
        // Absent: the server chosen on the screen, Happ's User-Agent, the install's id.
        assertNull(o.index)
        assertNull(o.userAgent)
        assertNull(o.hwid)
        assertEquals(1500, o.mtu)
        assertEquals("1.1.1.1", o.dns)
        assertFalse(o.ipv6)
        assertEquals("https://www.gstatic.com/generate_204", o.probeUrl)
        assertEquals("warning", o.logLevel)
    }

    @Test
    fun `every key is read`() {
        val o = parse(
            "xraysub=$url", "xrayidx=3", "xrayua=Happ/1.0", "xraymtu=1280", "xraydns=9.9.9.9",
            "xrayv6=1", "xrayprobe=https://cp.example/ok", "xrayloglevel=DEBUG",
        )!!
        assertEquals(3, o.index)
        assertEquals("Happ/1.0", o.userAgent)
        assertEquals(1280, o.mtu)
        assertEquals("9.9.9.9", o.dns)
        assertTrue(o.ipv6)
        assertEquals("https://cp.example/ok", o.probeUrl)
        assertEquals("debug", o.logLevel)
        assertTrue(parse("xraysub=$url", "xrayv6=true")!!.ipv6)
        assertFalse(parse("xraysub=$url", "xrayv6=0")!!.ipv6)
    }

    @Test
    fun `bad values take the defaults`() {
        val o = parse(
            "xraysub=$url", "xrayidx=-1", "xrayua=", "xraymtu=575", "xraydns=1.1.1.256",
            "xrayprobe=http://cp.example/", "xrayloglevel=trace",
        )!!
        assertNull(o.index)
        assertNull(o.userAgent)
        assertEquals(1500, o.mtu)
        assertEquals("1.1.1.1", o.dns)
        assertEquals(XrayOverrides.DEFAULT_PROBE_URL, o.probeUrl)
        assertEquals("warning", o.logLevel)
        assertEquals(1500, parse("xraysub=$url", "xraymtu=9001")!!.mtu)
        assertEquals(576, parse("xraysub=$url", "xraymtu=576")!!.mtu)
        assertEquals(9000, parse("xraysub=$url", "xraymtu=9000")!!.mtu)
        assertNull(parse("xraysub=$url", "xrayidx=x")!!.index)
        assertEquals(0, parse("xraysub=$url", "xrayidx=0")!!.index)
        for (dns in listOf("1.1.1", "1.1.1.1.1", "::1", "dns.google", "1.1.1.-1", "1.1.1.1 "))
            assertEquals(dns, "1.1.1.1", parse("xraysub=$url", "xraydns=$dns x")!!.dns)
        assertEquals("8.8.4.4", parse("xraysub=$url", "xraydns=8.8.4.4")!!.dns)
    }

    @Test
    fun `xrayfile wins over xraysub`() {
        val o = parse("xraysub=$url", "xrayfile=sub.json")!!
        assertEquals(XrayOverrides.Source.AppFile("sub.json"), o.source)
        // In either order.
        assertEquals(XrayOverrides.Source.AppFile("sub.json"), parse("xrayfile=sub.json", "xraysub=$url")!!.source)
        // An empty xrayfile is no file: the URL is taken.
        assertEquals(XrayOverrides.Source.Url(url), parse("xrayfile=", "xraysub=$url")!!.source)
    }

    @Test
    fun `asked for but unusable is still a source, one that fails`() {
        for (lines in listOf(
            listOf("xraysub=http://panel.example/sub/1"),
            listOf("xraysub="),
            listOf("xraysub=not a url"),
            listOf("xrayfile=../shared_prefs/x.xml"),
            listOf("xrayfile=/sdcard/sub.json"),
            listOf("xrayfile=.."),
            listOf("xrayfile="),
        )) {
            val o = XrayOverrides.parse(lines)
            assertNotNull(lines.toString(), o)
            assertTrue(lines.toString(), o!!.source is XrayOverrides.Source.Invalid)
        }
        // The reason never repeats the value.
        val reason = (parse("xraysub=http://panel.example/sub/secret")!!.source as XrayOverrides.Source.Invalid).reason
        assertFalse(reason, reason.contains("secret"))
    }

    @Test
    fun `the url stays out of toString`() {
        val text = parse("xraysub=$url")!!.toString()
        assertFalse(text, text.contains("0123456789abcdef"))
        assertFalse(text, text.contains("panel.example"))
    }

    @Test
    fun `the device id is read`() {
        assertNull(parse("xraysub=$url")!!.hwid)
        assertEquals("dev-01.A_b", parse("xraysub=$url", "xrayhwid= dev-01.A_b ")!!.hwid)
        val max = "a".repeat(64)
        assertEquals(max, parse("xraysub=$url", "xrayhwid=$max")!!.hwid)
    }

    @Test
    fun `malformed device ids are ignored`() {
        for (id in listOf("", "a".repeat(65), "dev 01", "dev\r\nx-evil: 1", "dev:01", "dev/01", "устройство", "dev\u0000"))
            assertNull(id, parse("xraysub=$url", "xrayhwid=$id")!!.hwid)
    }

    @Test
    fun `the device id stays out of toString`() {
        val text = parse("xraysub=$url", "xrayhwid=devid42secret")!!.toString()
        assertFalse(text, text.contains("devid42secret"))
        assertFalse(text, text.contains("0123456789abcdef"))
        assertTrue(text, text.contains("hwid=<hidden>"))
        assertTrue(parse("xraysub=$url")!!.toString().contains("hwid=none"))
    }

    @Test
    fun `xrayroute=off turns the routing profile off`() {
        assertTrue(XrayOverrides.NONE.routing)
        assertTrue(parse("xraysub=$url")!!.routing)
        // Alone it is an override like any other key, with the API's subscription.
        val off = parse("xrayroute=off")!!
        assertNull(off.source)
        assertFalse(off.routing)
        assertFalse(parse("xrayroute= OFF ")!!.routing)
        // Anything else keeps it on.
        assertTrue(parse("xrayroute=on")!!.routing)
        assertTrue(parse("xrayroute=")!!.routing)
    }

    @Test
    fun `xrayroute=merge merges the profile, off and the default do not`() {
        assertFalse(XrayOverrides.NONE.mergeProfile)
        assertFalse(parse("xraysub=$url")!!.mergeProfile)
        assertFalse(parse("xrayroute=off")!!.mergeProfile)
        val merge = parse("xrayroute= Merge ")!!
        assertTrue(merge.mergeProfile)
        assertTrue(merge.routing)
        assertTrue(merge.toString().contains("merge=true"))
    }

    @Test
    fun `xrayfakedns forces FakeDNS either way`() {
        assertNull(XrayOverrides.NONE.fakeDns)
        assertNull(parse("xraysub=$url")!!.fakeDns)
        assertEquals(true, parse("xrayfakedns=on")!!.fakeDns)
        assertEquals(true, parse("xrayfakedns= ON")!!.fakeDns)
        assertEquals(false, parse("xrayfakedns=off")!!.fakeDns)
        assertNull(parse("xrayfakedns=maybe")!!.fakeDns)
        // Alone it is an override like any other key, with the API's subscription.
        assertNull(parse("xrayfakedns=on")!!.source)
        assertTrue(parse("xrayfakedns=on")!!.toString().contains("fakeDns=true"))
    }

    @Test
    fun `options for native`() {
        val o = parse("xraysub=$url", "xraymtu=1400", "xrayloglevel=info")!!
        val prepare = JSONObject(o.prepareOptions())
        assertEquals(1400, prepare.getInt("mtu"))
        assertEquals("info", prepare.getString("log_level"))
        val start = JSONObject(o.startOptions("/data/user/0/pkg/files/xray"))
        assertEquals("/data/user/0/pkg/files/xray", start.getString("asset_dir"))
        assertEquals("info", start.getString("log_level"))
        assertEquals("doh", start.getString("server_dns"))
        assertEquals("doh", JSONObject(XrayOverrides.NONE.startOptions("/x")).getString("server_dns"))
    }

    @Test
    fun `xraysrvdns=system resolves the server with the network's DNS`() {
        assertTrue(XrayOverrides.NONE.serverDoh)
        val system = parse("xraysrvdns= System")!!
        assertFalse(system.serverDoh)
        assertEquals("system", JSONObject(system.startOptions("/x")).getString("server_dns"))
        assertTrue(system.toString().contains("serverDns=system"))
        // Anything else keeps DoH.
        assertTrue(parse("xraysrvdns=doh")!!.serverDoh)
        assertNull(system.source)
    }

    @Test
    fun `xraysubfb stands in for the panel's spare address, https only, hidden`() {
        assertNull(XrayOverrides.NONE.subscriptionFallback)
        val spare = "https://spare.example/sub/0123456789abcdef"
        val o = parse("xraysubfb=$spare")!!
        assertEquals(spare, o.subscriptionFallback)
        assertNull(o.source)
        assertFalse(o.toString().contains("spare.example"))
        assertTrue(o.toString().contains("subscriptionFallback=<hidden>"))
        assertNull(parse("xraysubfb=http://spare.example/sub")!!.subscriptionFallback)
        assertNull(parse("xraysubfb=")!!.subscriptionFallback)
    }

    @Test
    fun `a release does not read the file`() {
        val file = File.createTempFile("ab-xray", ".txt")
        try {
            file.writeText("xraysub=$url\n")
            assertNull(XrayOverrides.load(debug = false, file = file))
            assertEquals(XrayOverrides.Source.Url(url), XrayOverrides.load(debug = true, file = file)!!.source)
            // An unreadable path is not even touched in a release.
            assertNull(XrayOverrides.load(debug = false, file = File(file.parentFile, "no-such-dir/ab.txt")))
        } finally {
            file.delete()
        }
        assertNull(XrayOverrides.load(debug = true, file = file))
    }
}
