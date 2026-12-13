/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.HappRoutingProfile.Category.BLOCK
import com.wireguard.android.xray.HappRoutingProfile.Category.DIRECT
import com.wireguard.android.xray.HappRoutingProfile.Category.PROXY
import com.wireguard.android.xray.HappRoutingProfile.DnsServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class HappRoutingProfileTest {
    /** Modelled on the profile seen live on 2026-12-11 (made-up hosts). */
    private fun bypassJson(): JSONObject = JSONObject()
        .put("Name", "Bypass RU")
        .put("GlobalProxy", true)
        .put("RouteOrder", "block-proxy-direct")
        .put("RemoteDNSType", "DoH")
        .put("RemoteDNSDomain", "https://8.8.8.8/dns-query")
        .put("RemoteDNSIP", "8.8.8.8")
        .put("DomesticDNSType", "DoH")
        .put("DomesticDNSDomain", "https://77.88.8.8/dns-query")
        .put("DomesticDNSIP", "77.88.8.8")
        .put("Geoipurl", "https://cdn.panel.example/geo/geoip.dat")
        .put("Geositeurl", "https://cdn.panel.example/geo/geosite.dat")
        .put("LastUpdated", 1765400000)
        .put("DnsHosts", JSONObject().put("dns.panel.example", "8.8.4.4"))
        .put("DirectSites", JSONArray(listOf("geosite:private", "geosite:category-ru")))
        .put("DirectIp", JSONArray(listOf("geoip:private", "geoip:direct")))
        .put("ProxySites", JSONArray(listOf("domain:blocked.example")))
        .put("ProxyIp", JSONArray())
        .put("BlockSites", JSONArray(listOf("geosite:category-ads-all")))
        .put("BlockIp", JSONArray())
        .put("DomainStrategy", "IPIfNonMatch")
        .put("FakeDNS", false)
        .put("UseChunkFiles", true)

    private fun header(json: String, verb: String = "add", urlSafe: Boolean = false, pad: Boolean = true): String {
        val enc = (if (urlSafe) Base64.getUrlEncoder() else Base64.getEncoder()).let { if (pad) it else it.withoutPadding() }
        return "happ://routing/$verb/" + enc.encodeToString(json.toByteArray(Charsets.UTF_8))
    }

    private fun parse(o: JSONObject) = HappRoutingProfile.fromJson(o.toString())

    @Test
    fun `the live key set parses into every field`() {
        val p = HappRoutingProfile.fromHeader(header(bypassJson().toString()))!!
        assertEquals("Bypass RU", p.name)
        assertTrue(p.globalProxy)
        assertEquals(listOf(BLOCK, PROXY, DIRECT), p.routeOrder)
        assertEquals(DnsServer(DnsServer.Type.DOH, "https://8.8.8.8/dns-query", "8.8.8.8"), p.remoteDns)
        assertEquals(DnsServer(DnsServer.Type.DOH, "https://77.88.8.8/dns-query", "77.88.8.8"), p.domesticDns)
        assertEquals("https://cdn.panel.example/geo/geoip.dat", p.geoipUrl)
        assertEquals("https://cdn.panel.example/geo/geosite.dat", p.geositeUrl)
        assertEquals(1765400000L, p.lastUpdated)
        assertEquals(mapOf("dns.panel.example" to "8.8.4.4"), p.dnsHosts)
        assertEquals(listOf("geosite:private", "geosite:category-ru"), p.directSites)
        assertEquals(listOf("geoip:private", "geoip:direct"), p.directIp)
        assertEquals(listOf("domain:blocked.example"), p.proxySites)
        assertEquals(emptyList<String>(), p.proxyIp)
        assertEquals(listOf("geosite:category-ads-all"), p.blockSites)
        assertEquals("IPIfNonMatch", p.domainStrategy)
        assertFalse(p.fakeDns)
        assertTrue(p.useChunkFiles)
        assertEquals(0, p.droppedEntries)
    }

    @Test
    fun `both verbs, both alphabets, with and without padding`() {
        // A Name with '?' and '>' makes the standard and URL-safe encodings differ.
        val json = bypassJson().put("Name", "Bypass RU ??>>").toString()
        val std = Base64.getEncoder().encodeToString(json.toByteArray())
        val safe = Base64.getUrlEncoder().encodeToString(json.toByteArray())
        assertTrue("the test must exercise both alphabets", std != safe)
        for (verb in listOf("add", "onadd", "ADD", "OnAdd"))
            for (urlSafe in listOf(false, true))
                for (pad in listOf(false, true)) {
                    val p = HappRoutingProfile.fromHeader(header(json, verb, urlSafe, pad))
                    assertEquals("$verb $urlSafe $pad", "Bypass RU ??>>", p?.name)
                }
        // Surrounding spaces, a trailing slash, percent-escaped padding, wrapped lines.
        assertNotNull(HappRoutingProfile.fromHeader("  " + header(json) + "/  "))
        assertNotNull(HappRoutingProfile.fromHeader(header(json).replace("=", "%3D")))
        assertNotNull(HappRoutingProfile.fromHeader("happ://routing/onadd/" + Base64.getMimeEncoder().encodeToString(json.toByteArray())))
    }

    @Test
    fun `garbage is null, never an exception`() {
        val good = header(bypassJson().toString())
        val b64 = good.substringAfterLast('/')
        for (v in listOf(
            null, "", "   ", "happ://routing/add/", "happ://routing/add", "happ://routing/off",
            "happ://routing/delete/$b64", "vless://$b64", "https://panel.example/$b64",
            "happ://routing/add/!!!!", "happ://routing/add/${b64}A", "happ://routing/add/${b64.dropLast(1)}===",
            "happ://routing/add/" + Base64.getEncoder().encodeToString("not json".toByteArray()),
            "happ://routing/add/" + Base64.getEncoder().encodeToString("[1,2]".toByteArray()),
            "happ://routing/add/" + Base64.getEncoder().encodeToString(byteArrayOf(0x7b, 0xff.toByte(), 0x7d)),
            "happ://routing/add/" + Base64.getEncoder().encodeToString("[".repeat(60_000).toByteArray()),
        )) assertNull(v, HappRoutingProfile.fromHeader(v))
    }

    @Test
    fun `the decoded size is capped at 64 KiB`() {
        val base = bypassJson().put("Pad", "").toString()
        val fits = bypassJson().put("Pad", "x".repeat(HappRoutingProfile.MAX_DECODED_BYTES - base.length)).toString()
        assertEquals(HappRoutingProfile.MAX_DECODED_BYTES, fits.toByteArray().size)
        assertNotNull(HappRoutingProfile.fromHeader(header(fits)))
        val over = bypassJson().put("Pad", "x".repeat(HappRoutingProfile.MAX_DECODED_BYTES - base.length + 1)).toString()
        assertNull(HappRoutingProfile.fromHeader(header(over)))
        // Far past the cap is refused before decoding.
        assertNull(HappRoutingProfile.fromHeader("happ://routing/add/" + "A".repeat(10_000_000)))
    }

    @Test
    fun `routing off is recognised`() {
        assertTrue(HappRoutingProfile.headerTurnsOff("happ://routing/off"))
        assertTrue(HappRoutingProfile.headerTurnsOff(" HAPP://routing/off/ "))
        assertFalse(HappRoutingProfile.headerTurnsOff(header(bypassJson().toString())))
        assertFalse(HappRoutingProfile.headerTurnsOff(null))
    }

    @Test
    fun `base64 decoding matches the JDK for every length`() {
        for (len in 0..40) {
            val bytes = ByteArray(len) { (it * 37 + 11).toByte() }
            for (enc in listOf(Base64.getEncoder(), Base64.getUrlEncoder(), Base64.getEncoder().withoutPadding(), Base64.getUrlEncoder().withoutPadding()))
                assertArrayEquals("len $len", bytes, HappRoutingProfile.decodeBase64(enc.encodeToString(bytes), 1024))
        }
        assertNull(HappRoutingProfile.decodeBase64("AAAAA", 1024))
        assertNull(HappRoutingProfile.decodeBase64("AA=A", 1024))
        assertNull(HappRoutingProfile.decodeBase64("AAAA", 2))
    }

    @Test
    fun `entries are trimmed, deduplicated, and the unusable ones dropped`() {
        val o = bypassJson()
            .put("DirectSites", JSONArray(listOf(
                " geosite:private ", "geosite:private", "", 42, JSONObject.NULL,
                "full:a.example", "regexp:^a(", "regexp:^ok\\.example$", "ext:../etc/passwd:x", "ext:my.dat:tag",
                "ext:my.dat:", "has space.example", "x".repeat(HappRoutingProfile.MAX_ENTRY_LENGTH + 1), "geosite:bad tag",
                "keyword:", "plain.example",
            )))
            .put("DirectIp", JSONArray(listOf(
                "geoip:private", "geoip:!ru", "10.0.0.0/8", "fd00::/8", "1.2.3.4", "::1", "300.1.1.1", "1.2.3.4/33",
                "example.com", "fd00::/129", "ext:ip.dat:ru", "01.2.3.4",
            )))
        val p = parse(o)!!
        assertEquals(
            listOf("geosite:private", "full:a.example", "regexp:^ok\\.example$", "ext:my.dat:tag", "plain.example"),
            p.directSites,
        )
        assertEquals(listOf("geoip:private", "geoip:!ru", "10.0.0.0/8", "fd00::/8", "1.2.3.4", "::1", "ext:ip.dat:ru"), p.directIp)
        // 42, null, the bad regexp, the path, the empty ext tag, the space, the long one, the bad tag,
        // the empty keyword; then 300.1.1.1, /33, the name, /129 and the leading zero.
        assertEquals(14, p.droppedEntries)
    }

    @Test
    fun `a list past the count cap refuses the profile`() {
        val many = JSONArray((0..HappRoutingProfile.MAX_ENTRIES).map { "full:h$it.example" })
        assertNull(parse(bypassJson().put("ProxySites", many)))
        val enough = JSONArray((1..HappRoutingProfile.MAX_ENTRIES).map { "full:h$it.example" })
        assertEquals(HappRoutingProfile.MAX_ENTRIES, parse(bypassJson().put("ProxySites", enough))!!.proxySites.size)
    }

    @Test
    fun `a list that is not an array is empty`() {
        val p = parse(bypassJson().put("BlockSites", "geosite:ads"))!!
        assertEquals(emptyList<String>(), p.blockSites)
        assertEquals(1, p.droppedEntries)
    }

    @Test
    fun `URLs must be https`() {
        val p = parse(
            bypassJson().put("Geoipurl", "http://cdn.panel.example/geoip.dat")
                .put("Geositeurl", "https://user@cdn.panel.example/geosite.dat"),
        )!!
        assertNull(p.geoipUrl)
        assertNull(p.geositeUrl)
        assertEquals(2, p.droppedEntries)
        assertTrue(HappRoutingProfile.isHttpsUrl("https://[2001:db8::1]:8443/dns-query"))
        assertFalse(HappRoutingProfile.isHttpsUrl("https://a.example:0/x"))
        assertFalse(HappRoutingProfile.isHttpsUrl("https:///x"))
        assertFalse(HappRoutingProfile.isHttpsUrl("ftp://a.example/x"))
    }

    @Test
    fun `DNS servers need a valid IP or DoH URL`() {
        // DoH with an http URL falls back to DoU on the IP.
        val p = parse(bypassJson().put("RemoteDNSDomain", "http://8.8.8.8/dns-query"))!!
        assertEquals(DnsServer(DnsServer.Type.DOU, null, "8.8.8.8"), p.remoteDns)
        // DoH with a name and no IP stays DoH.
        val q = parse(bypassJson().put("RemoteDNSDomain", "https://dns.panel.example/dns-query").put("RemoteDNSIP", ""))!!
        assertEquals(DnsServer(DnsServer.Type.DOH, "https://dns.panel.example/dns-query", null), q.remoteDns)
        // DoU with a name for an IP: no server.
        val r = parse(bypassJson().put("DomesticDNSType", "DoU").put("DomesticDNSIP", "dns.panel.example"))!!
        assertNull(r.domesticDns)
        assertEquals(1, r.droppedEntries)
        // An unknown type is DoU (Happ's default).
        val s = parse(bypassJson().put("DomesticDNSType", "DoT"))!!
        assertEquals(DnsServer(DnsServer.Type.DOU, null, "77.88.8.8"), s.domesticDns)
        // IPv6.
        val t = parse(bypassJson().put("RemoteDNSType", "DoU").put("RemoteDNSIP", "2001:4860:4860::8888"))!!
        assertEquals("2001:4860:4860::8888", t.remoteDns?.ip)
    }

    @Test
    fun `DnsHosts keeps names to IP literals only`() {
        val hosts = JSONObject().put("a.example", "1.1.1.1").put("b.example", "b-alias.example")
            .put("c.example", JSONArray(listOf("1.1.1.1"))).put("bad key", "1.1.1.1").put("geosite:ru-hosts", "::1")
        val p = parse(bypassJson().put("DnsHosts", hosts))!!
        assertEquals(mapOf("a.example" to "1.1.1.1", "geosite:ru-hosts" to "::1"), p.dnsHosts)
        assertEquals(3, p.droppedEntries)
    }

    @Test
    fun `booleans, times, orders and strategies in their accepted spellings`() {
        val p = parse(
            bypassJson().put("GlobalProxy", "false").put("FakeDNS", "TRUE").put("UseChunkFiles", "nope")
                .put("LastUpdated", "1765400001").put("RouteOrder", "Direct-Proxy-Block").put("DomainStrategy", "ipondemand"),
        )!!
        assertFalse(p.globalProxy)
        assertTrue(p.fakeDns)
        assertTrue(p.useChunkFiles)
        assertEquals(1765400001L, p.lastUpdated)
        assertEquals(listOf(DIRECT, PROXY, BLOCK), p.routeOrder)
        assertEquals("IPOnDemand", p.domainStrategy)

        assertNull(parse(bypassJson().put("LastUpdated", ""))!!.lastUpdated)
        assertNull(parse(bypassJson().put("LastUpdated", -5))!!.lastUpdated)
        assertEquals(1765400000L, parse(bypassJson().put("LastUpdated", 1765400000.0))!!.lastUpdated)
        assertEquals("IPIfNonMatch", parse(bypassJson().put("DomainStrategy", "UseIP"))!!.domainStrategy)
        for (bad in listOf("block-proxy", "block-block-direct", "block-proxy-direct-x", "", "random"))
            assertEquals(bad, HappRoutingProfile.DEFAULT_ORDER, parse(bypassJson().put("RouteOrder", bad))!!.routeOrder)
        // Missing keys take Happ's defaults.
        val bare = HappRoutingProfile.fromJson("{}")!!
        assertTrue(bare.globalProxy)
        assertEquals(HappRoutingProfile.DEFAULT_ORDER, bare.routeOrder)
        assertNull(bare.remoteDns)
        assertNull(bare.geoipUrl)
        assertEquals("IPIfNonMatch", bare.domainStrategy)
        assertFalse(bare.fakeDns)
        assertTrue(bare.useChunkFiles)
    }

    @Test
    fun `unknown keys are ignored`() {
        assertEquals(parse(bypassJson()), parse(bypassJson().put("Future", JSONObject().put("x", 1))))
    }

    @Test
    fun `toJson round-trips`() {
        val p = parse(bypassJson().put("GlobalProxy", "false").put("RouteOrder", "proxy-direct-block"))!!
        assertEquals(p, HappRoutingProfile.fromJson(p.toJson()))
        val bare = HappRoutingProfile.fromJson("{}")!!
        assertEquals(bare, HappRoutingProfile.fromJson(bare.toJson()))
        assertNull(HappRoutingProfile.fromJson(null))
        assertNull(HappRoutingProfile.fromJson("{"))
    }

    @Test
    fun `toString prints no entry and no URL`() {
        val text = parse(bypassJson())!!.toString()
        for (secret in listOf("category-ru", "blocked.example", "panel.example", "8.8.4.4", "https"))
            assertFalse(text, text.contains(secret))
        assertTrue(text, text.contains("Bypass RU"))
    }

    @Test
    fun `IP literals`() {
        for (ok in listOf("0.0.0.0", "255.255.255.255", "::", "::1", "1::", "2001:db8::1", "fe80:0:0:0:0:0:0:1", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8"))
            assertTrue(ok, HappRoutingProfile.isIpLiteral(ok))
        for (bad in listOf("", "1.2.3", "1.2.3.4.5", "256.1.1.1", "01.1.1.1", "a.b.c.d", "1:2:3:4:5:6:7:8:9", "1::2::3", ":1", "12345::",
            "1:2:3:4:5:6:7::8", "dns.google", " 1.1.1.1"))
            assertFalse(bad, HappRoutingProfile.isIpLiteral(bad))
    }

    @Test
    fun `geo files and the profile without one`() {
        val p = parse(bypassJson().put("ProxyIp", JSONArray(listOf("ext:extra.dat:tg", "91.108.4.0/22"))))!!
        assertEquals(setOf("geosite.dat", "geoip.dat", "extra.dat"), p.geoFiles())
        val noSite = p.withoutGeoFiles(setOf("geosite.dat"))
        assertEquals(emptyList<String>(), noSite.directSites)
        assertEquals(listOf("domain:blocked.example"), noSite.proxySites)
        assertEquals(emptyList<String>(), noSite.blockSites)
        assertEquals(p.directIp, noSite.directIp)
        assertEquals(setOf("geoip.dat", "extra.dat"), noSite.geoFiles())
        val bare = p.withoutGeoFiles(setOf("geosite.dat", "geoip.dat", "extra.dat"))
        assertEquals(emptySet<String>(), bare.geoFiles())
        assertEquals(listOf("91.108.4.0/22"), bare.proxyIp)
        assertEquals(p.dnsHosts, bare.dnsHosts)
        assertEquals(p, p.withoutGeoFiles(emptySet()))
    }

    @Test
    fun `geo codes as Xray looks them up`() {
        fun site(e: String) = HappRoutingProfile.geoCodeOf(e, site = true)
        fun ip(e: String) = HappRoutingProfile.geoCodeOf(e, site = false)
        assertEquals("geosite.dat" to "CATEGORY-RU", site("geosite:category-ru"))
        // Attributes are filtered after the entry is loaded: the code is before the first '@'.
        assertEquals("geosite.dat" to "GOOGLE", site("geosite:google@cn"))
        assertEquals("geosite.dat" to "GOOGLE", site("geosite:Google@CN@ads"))
        assertEquals("extra.dat" to "TG", site("ext:extra.dat:tg"))
        assertEquals("geoip.dat" to "PRIVATE", site("ext:geoip.dat:private"))
        // IP: leading '!'s are a reverse match; an '@' is part of the code there.
        assertEquals("geoip.dat" to "CN", ip("geoip:!cn"))
        assertEquals("geoip.dat" to "CN", ip("geoip:!!cn"))
        assertEquals("geoip.dat" to "RU@X", ip("geoip:ru@x"))
        assertEquals("extra.dat" to "TG", ip("ext:extra.dat:!tg"))
        for (none in listOf("domain:example.ru", "full:a.example", "regexp:^a$", "keyword:ads", "plain"))
            assertEquals(none, null, site(none))
        for (none in listOf("10.0.0.0/8", "::1", "geoip:!"))
            assertEquals(none, null, ip(none))
        // A sites entry that reads geoip:... is no geo entry there.
        assertEquals(null, site("geoip:ru"))
    }

    @Test
    fun `the profile's codes and the profile without some`() {
        val p = parse(bypassJson().put("ProxyIp", JSONArray(listOf("ext:extra.dat:tg", "geoip:!ru", "91.108.4.0/22"))))!!
        val codes = p.geoCodes()
        assertEquals(setOf("TG"), codes["extra.dat"])
        assertTrue(codes["geoip.dat"]!!.contains("RU"))
        assertEquals(p.geoFiles(), codes.keys)
        val noRu = p.withoutGeoEntries { file, code -> file == "geoip.dat" && code == "RU" }
        assertEquals(listOf("ext:extra.dat:tg", "91.108.4.0/22"), noRu.proxyIp)
        assertEquals(p.directSites, noRu.directSites)
        assertEquals(p, p.withoutGeoEntries { _, _ -> false })
    }
}
