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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HappRoutingTest {
    /** A Happ-style config of the subscription: proxy first, then direct and block. */
    private fun config(): JSONObject = JSONObject(
        """
        {
          "remarks": "Server A",
          "inbounds": [{"tag": "socks", "port": 10808, "protocol": "socks"}],
          "outbounds": [
            {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": "vpn.panel.example", "port": 443}]}},
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"}
          ],
          "dns": {"servers": ["1.1.1.1", "1.0.0.1"]},
          "routing": {"rules": [{"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"}]}
        }
        """,
    )

    /** The "Bypass RU" key set, shortened lists, made-up hosts. */
    private val bypass = HappRoutingProfile(
        name = "Bypass RU",
        globalProxy = true,
        routeOrder = listOf(BLOCK, PROXY, DIRECT),
        remoteDns = DnsServer(DnsServer.Type.DOH, "https://8.8.8.8/dns-query", "8.8.8.8"),
        domesticDns = DnsServer(DnsServer.Type.DOH, "https://77.88.8.8/dns-query", "77.88.8.8"),
        geoipUrl = "https://cdn.panel.example/geoip.dat",
        geositeUrl = "https://cdn.panel.example/geosite.dat",
        lastUpdated = 1765400000L,
        dnsHosts = mapOf("dns.panel.example" to "8.8.4.4"),
        directSites = listOf("geosite:private", "geosite:category-ru"),
        directIp = listOf("geoip:private", "geoip:direct"),
        proxySites = listOf("domain:blocked.example"),
        proxyIp = listOf("91.108.4.0/22"),
        blockSites = listOf("geosite:category-ads-all"),
        blockIp = emptyList(),
        domainStrategy = "IPIfNonMatch",
        fakeDns = false,
        useChunkFiles = true,
    )

    /**
     * [v] as plain maps, lists and values, for comparing JSON by content. Not
     * JSONObject.similar: the compile classpath has Android's org.json, which
     * lacks it.
     */
    private fun canon(v: Any?): Any? = when (v) {
        is JSONObject -> v.keys().asSequence().associateWith { canon(v.opt(it)) }
        is JSONArray -> (0 until v.length()).map { canon(v.opt(it)) }
        is Number -> if (v.toDouble() == Math.floor(v.toDouble())) v.toLong() else v.toDouble()
        JSONObject.NULL -> null
        else -> v
    }

    private fun sameJson(a: Any?, b: Any?) = canon(a) == canon(b)

    private fun assertJson(expected: String, actual: Any?) {
        val e = if (expected.trimStart().startsWith("[")) JSONArray(expected) else JSONObject(expected)
        assertEquals(canon(e), canon(actual))
    }

    private fun rules(cfg: JSONObject): List<JSONObject> =
        cfg.getJSONObject("routing").getJSONArray("rules").let { a -> (0 until a.length()).map { a.getJSONObject(it) } }

    @Test
    fun `the minimal Happ config gets the complete routing and dns`() {
        val out = HappRouting.apply(config(), bypass)
        assertJson(
            """
            {
              "domainStrategy": "IPIfNonMatch",
              "rules": [
                {"type": "field", "ip": ["8.8.8.8"], "outboundTag": "proxy"},
                {"type": "field", "ip": ["77.88.8.8"], "outboundTag": "direct"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
                {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
                {"type": "field", "domain": ["domain:blocked.example"], "outboundTag": "proxy"},
                {"type": "field", "ip": ["91.108.4.0/22"], "outboundTag": "proxy"},
                {"type": "field", "domain": ["geosite:private", "geosite:category-ru"], "outboundTag": "direct"},
                {"type": "field", "ip": ["geoip:private", "geoip:direct"], "outboundTag": "direct"}
              ]
            }
            """,
            out.getJSONObject("routing"),
        )
        assertJson(
            """
            {
              "servers": [
                {"address": "https://8.8.8.8/dns-query"},
                {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
              ],
              "hosts": {"dns.panel.example": "8.8.4.4"}
            }
            """,
            out.getJSONObject("dns"),
        )
        // Inbounds and outbounds as they were: native replaces the inbounds and adds the dns outbound.
        assertJson(config().getJSONArray("inbounds").toString(), out.getJSONArray("inbounds"))
        assertJson(config().getJSONArray("outbounds").toString(), out.getJSONArray("outbounds"))
        assertEquals("Server A", out.getString("remarks"))
    }

    @Test
    fun `the input config is not changed`() {
        val cfg = config()
        val before = cfg.toString()
        HappRouting.apply(cfg, bypass.copy(globalProxy = false))
        assertTrue(sameJson(JSONObject(before), cfg))
    }

    /** The outbound tags of the profile's list rules, in order (resolver pins and the bittorrent rule skipped). */
    private fun listOrder(p: HappRoutingProfile): List<String> =
        rules(HappRouting.apply(config(), p)).drop(3).map { r ->
            (if (r.has("domain")) "sites:" else if (r.has("ip")) "ip:" else "all:") + r.getString("outboundTag")
        }

    @Test
    fun `RouteOrder decides which list is checked first`() {
        assertEquals(
            listOf("sites:block", "sites:proxy", "ip:proxy", "sites:direct", "ip:direct"),
            listOrder(bypass),
        )
        assertEquals(
            listOf("sites:direct", "ip:direct", "sites:proxy", "ip:proxy", "sites:block"),
            listOrder(bypass.copy(routeOrder = listOf(DIRECT, PROXY, BLOCK))),
        )
        assertEquals(
            listOf("sites:proxy", "ip:proxy", "sites:direct", "ip:direct", "sites:block"),
            listOrder(bypass.copy(routeOrder = listOf(PROXY, DIRECT, BLOCK))),
        )
        // An empty list gives no rule.
        assertEquals(
            listOf("sites:block", "sites:direct", "ip:direct"),
            listOrder(bypass.copy(proxySites = emptyList(), proxyIp = emptyList())),
        )
    }

    @Test
    fun `GlobalProxy decides where unmatched traffic goes`() {
        // True, proxy first: the first outbound already is the default, no rule.
        assertFalse(rules(HappRouting.apply(config(), bypass)).any { it.has("network") })
        // False: a catch-all to direct, last.
        val off = rules(HappRouting.apply(config(), bypass.copy(globalProxy = false)))
        assertJson("""{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}""", off.last())
        assertEquals(1, off.count { it.has("network") })
        // True, but direct first in the config: a catch-all to the proxy.
        val cfg = config()
        val obs = cfg.getJSONArray("outbounds")
        val proxy = obs.getJSONObject(0)
        obs.put(0, obs.getJSONObject(1))
        obs.put(1, proxy)
        val on = rules(HappRouting.apply(cfg, bypass))
        assertJson("""{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}""", on.last())
    }

    @Test
    fun `outbounds are found by protocol when the tags differ`() {
        val cfg = JSONObject(
            """
            {"outbounds": [
              {"tag": "vless-reality", "protocol": "vless"},
              {"protocol": "freedom"},
              {"tag": "blocked", "protocol": "blackhole"}
            ]}
            """,
        )
        val out = HappRouting.apply(cfg, bypass)
        val obs = out.getJSONArray("outbounds")
        assertEquals(3, obs.length())
        // The untagged freedom gets a tag a rule can name.
        assertEquals("direct", obs.getJSONObject(1).getString("tag"))
        val tags = rules(out).map { it.getString("outboundTag") }
        assertEquals(listOf("vless-reality", "direct", "blocked", "vless-reality", "vless-reality", "direct", "direct"), tags)
    }

    @Test
    fun `a missing blackhole or freedom is appended, never put first`() {
        val cfg = JSONObject("""{"outbounds": [{"tag": "proxy", "protocol": "vless"}]}""")
        val out = HappRouting.apply(cfg, bypass.copy(globalProxy = false))
        assertJson(
            """[{"tag": "proxy", "protocol": "vless"}, {"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}]""",
            out.getJSONArray("outbounds"),
        )
        // Without block lists, no blackhole.
        val noBlock = HappRouting.apply(cfg, bypass.copy(blockSites = emptyList()))
        assertEquals(2, noBlock.getJSONArray("outbounds").length())
        // A tag is trusted over the protocol: Happ's docs ask providers to use the profile's tags.
        val tagged = JSONObject("""{"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "block", "protocol": "freedom"}]}""")
        val t = HappRouting.apply(tagged, bypass)
        assertEquals("block", rules(t)[2].getString("outboundTag"))
        assertEquals("direct", rules(t)[1].getString("outboundTag"))
        assertEquals(3, t.getJSONArray("outbounds").length())
    }

    @Test
    fun `DNS over UDP, resolver host names, hosts merged`() {
        val p = bypass.copy(
            remoteDns = DnsServer(DnsServer.Type.DOH, "https://dns.resolver.example/dns-query", "9.9.9.9"),
            domesticDns = DnsServer(DnsServer.Type.DOU, null, "77.88.8.1"),
            dnsHosts = mapOf("a.example" to "1.2.3.4"),
        )
        val cfg = config()
        cfg.getJSONObject("dns").put("hosts", JSONObject().put("a.example", "5.6.7.8").put("b.example", "5.6.7.9"))
            .put("queryStrategy", "UseIPv4")
        val out = HappRouting.apply(cfg, p)
        assertJson(
            """
            {
              "servers": [
                {"address": "https://dns.resolver.example/dns-query"},
                {"address": "77.88.8.1", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
              ],
              "hosts": {"a.example": "1.2.3.4", "b.example": "5.6.7.9", "dns.resolver.example": "9.9.9.9"},
              "queryStrategy": "UseIPv4"
            }
            """,
            out.getJSONObject("dns"),
        )
        val r = rules(out)
        assertJson("""{"type": "field", "ip": ["9.9.9.9"], "outboundTag": "proxy"}""", r[0])
        assertJson("""{"type": "field", "domain": ["full:dns.resolver.example"], "outboundTag": "proxy"}""", r[1])
        assertJson("""{"type": "field", "ip": ["77.88.8.1"], "outboundTag": "direct"}""", r[2])
    }

    @Test
    fun `without a remote resolver the config's own servers stay`() {
        val out = HappRouting.apply(config(), bypass.copy(remoteDns = null))
        assertJson(
            """
            {"servers": ["1.1.1.1", "1.0.0.1",
              {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}],
             "hosts": {"dns.panel.example": "8.8.4.4"}}
            """,
            out.getJSONObject("dns"),
        )
        // No direct sites: the domestic resolver would answer nothing, so it is left out.
        val noDirect = HappRouting.apply(config(), bypass.copy(directSites = emptyList()))
        assertEquals(1, noDirect.getJSONObject("dns").getJSONArray("servers").length())
        // No resolver at all anywhere but the domestic one: it answers everything.
        val bare = config().apply { remove("dns") }
        val only = HappRouting.apply(bare, bypass.copy(remoteDns = null, dnsHosts = emptyMap()))
        assertJson("""{"servers": [{"address": "https://77.88.8.8/dns-query"}]}""", only.getJSONObject("dns"))
    }

    @Test
    fun `one address for both resolvers is pinned once, to the proxy`() {
        val p = bypass.copy(domesticDns = DnsServer(DnsServer.Type.DOU, null, "8.8.8.8"))
        val r = rules(HappRouting.apply(config(), p))
        assertJson("""{"type": "field", "ip": ["8.8.8.8"], "outboundTag": "proxy"}""", r[0])
        assertJson("""{"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"}""", r[1])
    }

    @Test
    fun `geo files the result needs`() {
        val out = HappRouting.apply(config(), bypass)
        assertEquals(setOf("geoip.dat", "geosite.dat"), HappRouting.requiredGeoFiles(out))
        assertEquals(emptySet<String>(), HappRouting.requiredGeoFiles(config()))
        val ext = JSONObject("""{"routing": {"rules": [{"ip": "ext:extra.dat:tg", "outboundTag": "proxy"}]},
            "dns": {"hosts": {"geosite:ru-hosts": "1.1.1.1"}, "servers": [{"address": "1.1.1.1", "expectIPs": ["geoip:ru"]}]}}""")
        assertEquals(setOf("extra.dat", "geosite.dat", "geoip.dat"), HappRouting.requiredGeoFiles(ext))
    }

    @Test
    fun `a missing geo file degrades the profile instead of the connect`() {
        val a = HappRouting.applyWithFiles(config(), bypass, presentFiles = setOf("geoip.dat"))
        assertEquals(setOf("geosite.dat"), a.droppedFiles)
        assertEquals(emptySet<String>(), a.stillMissing)
        assertEquals(setOf("geoip.dat"), HappRouting.requiredGeoFiles(a.config))
        // The geosite lists are gone, the rest stays; DNS: the domestic resolver had only geosite domains.
        assertEquals(
            listOf("sites:proxy", "ip:proxy", "ip:direct"),
            rules(a.config).drop(3).map { (if (it.has("domain")) "sites:" else "ip:") + it.getString("outboundTag") },
        )
        assertEquals(1, a.config.getJSONObject("dns").getJSONArray("servers").length())

        val none = HappRouting.applyWithFiles(config(), bypass, presentFiles = emptySet())
        assertEquals(setOf("geoip.dat", "geosite.dat"), none.droppedFiles)
        assertEquals(emptySet<String>(), HappRouting.requiredGeoFiles(none.config))

        // A file the config's own rules read cannot be dropped: reported for the caller to refuse.
        val cfg = config()
        cfg.getJSONObject("routing").getJSONArray("rules").put(JSONObject().put("ip", JSONArray().put("geoip:ru")).put("outboundTag", "direct"))
        val own = HappRouting.applyWithFiles(cfg, bypass, presentFiles = emptySet())
        assertEquals(setOf("geoip.dat"), own.stillMissing)

        val all = HappRouting.applyWithFiles(config(), bypass, setOf("geoip.dat", "geosite.dat"))
        assertTrue(all.droppedFiles.isEmpty())
        assertTrue(sameJson(HappRouting.apply(config(), bypass), all.config))
    }

    // ---- FakeDNS ----

    @Test
    fun `FakeDNS off leaves inbounds, dns servers and no fakedns section`() {
        val out = HappRouting.apply(config(), bypass)
        assertFalse(out.has("fakedns"))
        assertEquals("https://8.8.8.8/dns-query", out.getJSONObject("dns").getJSONArray("servers").getJSONObject(0).getString("address"))
        assertFalse(out.getJSONArray("inbounds").getJSONObject(0).has("sniffing"))
        assertFalse(HappRouting.applyWithFiles(config(), bypass, setOf("geoip.dat", "geosite.dat")).fakeDns)
    }

    @Test
    fun `FakeDNS on - the exact dns, fakedns and sniffing`() {
        val out = HappRouting.apply(config(), bypass.copy(fakeDns = true))
        assertJson(
            """
            {
              "servers": [
                "fakedns",
                {"address": "https://8.8.8.8/dns-query"},
                {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}
              ],
              "hosts": {"dns.panel.example": "8.8.4.4"}
            }
            """,
            out.getJSONObject("dns"),
        )
        assertJson("""{"ipPool": "198.18.0.0/15", "poolSize": 65535}""", out.get("fakedns"))
        // The first inbound (native copies its sniffing onto the tun) and the rest alike.
        assertJson(
            """[{"tag": "socks", "port": 10808, "protocol": "socks",
                 "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}}]""",
            out.getJSONArray("inbounds"),
        )
        // Routing as without FakeDNS.
        assertJson(HappRouting.apply(config(), bypass).getJSONObject("routing").toString(), out.getJSONObject("routing"))
        // The override wins over the profile, both ways.
        assertFalse(HappRouting.apply(config(), bypass.copy(fakeDns = true), fakeDns = false).has("fakedns"))
        assertTrue(HappRouting.apply(config(), bypass, fakeDns = true).has("fakedns"))
        assertTrue(HappRouting.applyWithFiles(config(), bypass, setOf("geoip.dat", "geosite.dat"), fakeDns = true).fakeDns)
    }

    @Test
    fun `FakeDNS keeps the provider's sniffing and adds to it`() {
        val cfg = config()
        cfg.getJSONArray("inbounds").getJSONObject(0).put(
            "Sniffing",
            JSONObject().put("enabled", true).put("destOverride", JSONArray().put("http").put("TLS"))
                .put("routeOnly", true).put("metadataOnly", true).put("domainsExcluded", JSONArray().put("courier.push.apple.com")),
        )
        cfg.getJSONArray("inbounds").put(JSONObject().put("tag", "api").put("protocol", "dokodemo-door"))
        val ins = HappRouting.apply(cfg, bypass, fakeDns = true).getJSONArray("inbounds")
        assertJson(
            """{"enabled": true, "destOverride": ["http", "tls", "fakedns"], "metadataOnly": false, "routeOnly": false,
                "domainsExcluded": ["courier.push.apple.com"]}""",
            ins.getJSONObject(0).getJSONObject("sniffing"),
        )
        assertFalse("one spelling", ins.getJSONObject(0).has("Sniffing"))
        assertTrue(ins.getJSONObject(1).getJSONObject("sniffing").getJSONArray("destOverride").toString().contains("fakedns"))
    }

    @Test
    fun `FakeDNS on a config without inbounds, with IPv6, and without a real resolver`() {
        val bare = config().apply { remove("inbounds") }
        val out = HappRouting.apply(bare, bypass, fakeDns = true, ipv6 = true)
        assertJson(
            """[{"protocol": "tun", "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"], "metadataOnly": false, "routeOnly": false}}]""",
            out.getJSONArray("inbounds"),
        )
        assertJson(
            """[{"ipPool": "198.18.0.0/15", "poolSize": 32768}, {"ipPool": "2001:2::/48", "poolSize": 32768}]""",
            out.get("fakedns"),
        )
        // The provider's own fakedns entry and pool give way to ours.
        val own = config()
        own.put("fakedns", JSONObject().put("ipPool", "10.99.0.0/16").put("poolSize", 10))
        own.getJSONObject("dns").put("servers", JSONArray().put("fakedns").put("1.1.1.1"))
        val noRemote = HappRouting.apply(own, bypass.copy(remoteDns = null), fakeDns = true)
        assertJson(
            """["fakedns", "1.1.1.1", {"address": "https://77.88.8.8/dns-query", "domains": ["geosite:private", "geosite:category-ru"], "skipFallback": true}]""",
            noRemote.getJSONObject("dns").getJSONArray("servers"),
        )
        assertJson("""{"ipPool": "198.18.0.0/15", "poolSize": 65535}""", noRemote.get("fakedns"))
        // No resolver at all to keep behind it: not applied.
        val none = config().apply { remove("dns") }
        val p = bypass.copy(remoteDns = null, domesticDns = null)
        val a = HappRouting.applyWithFiles(none, p, setOf("geoip.dat", "geosite.dat"), fakeDns = true)
        assertFalse(a.fakeDns)
        assertFalse(a.config.has("fakedns"))
    }

    // ---- geo codes ----

    @Test
    fun `geo codes the result and a subscription need`() {
        val out = HappRouting.apply(config(), bypass)
        assertEquals(
            mapOf("geosite.dat" to setOf("CATEGORY-ADS-ALL", "PRIVATE", "CATEGORY-RU"), "geoip.dat" to setOf("PRIVATE", "DIRECT")),
            HappRouting.requiredGeoCodes(out),
        )
        val body = """[{"routing": {"rules": [{"ip": ["geoip:!ru", "ext:extra.dat:tg"], "outboundTag": "direct"}]}},
            {"dns": {"servers": [{"address": "1.1.1.1", "domains": ["geosite:google@cn"]}]}}, 7]"""
        assertEquals(
            mapOf("geoip.dat" to setOf("RU"), "extra.dat" to setOf("TG"), "geosite.dat" to setOf("GOOGLE")),
            HappRouting.subscriptionGeoCodes(body),
        )
        assertEquals(emptyMap<String, Set<String>>(), HappRouting.subscriptionGeoCodes("vless://not-json"))
    }

    @Test
    fun `a code missing from its file drops just its entries`() {
        val codes = mapOf(
            "geosite.dat" to XrayGeoFiles.Codes(setOf("CATEGORY-ADS-ALL", "PRIVATE", "CATEGORY-RU"), setOf("PRIVATE", "CATEGORY-ADS-ALL")),
            "geoip.dat" to XrayGeoFiles.Codes(setOf("PRIVATE", "DIRECT"), null),
        )
        val a = HappRouting.applyWithFiles(config(), bypass, setOf("geoip.dat", "geosite.dat"), codes)
        assertEquals(mapOf("geosite.dat" to setOf("CATEGORY-RU")), a.droppedCodes)
        assertTrue(a.stillMissingCodes.isEmpty())
        val r = rules(a.config)
        assertJson("""{"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"}""", r[r.size - 2])
        // geoip.dat's codes are unknown: its entries stay.
        assertJson("""{"type": "field", "ip": ["geoip:private", "geoip:direct"], "outboundTag": "direct"}""", r.last())
        // The domestic resolver's domains lose it too.
        assertJson("""["geosite:private"]""", a.config.getJSONObject("dns").getJSONArray("servers").getJSONObject(1).getJSONArray("domains"))

        // A code the server's own rules need and the file lacks: reported, not dropped.
        val cfg = config()
        cfg.getJSONObject("routing").getJSONArray("rules").put(JSONObject().put("domain", JSONArray().put("geosite:category-ru")).put("outboundTag", "direct"))
        val own = HappRouting.applyWithFiles(cfg, bypass, setOf("geoip.dat", "geosite.dat"), codes)
        assertEquals(mapOf("geosite.dat" to setOf("CATEGORY-RU")), own.stillMissingCodes)

        // Nothing known: as without codes.
        val unknown = HappRouting.applyWithFiles(config(), bypass, setOf("geoip.dat", "geosite.dat"), emptyMap())
        assertTrue(unknown.droppedCodes.isEmpty())
        assertTrue(sameJson(HappRouting.apply(config(), bypass), unknown.config))
    }

    @Test
    fun `a config without outbounds is left as it is`() {
        val cfg = JSONObject("""{"outbounds": []}""")
        assertTrue(sameJson(cfg, HappRouting.apply(cfg, bypass)))
    }
}
