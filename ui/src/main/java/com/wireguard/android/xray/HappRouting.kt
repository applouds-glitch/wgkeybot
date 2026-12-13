/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.HappRoutingProfile.Category
import com.wireguard.android.xray.HappRoutingProfile.DnsServer
import org.json.JSONArray
import org.json.JSONObject

/**
 * A [HappRoutingProfile] applied to one Xray config of the subscription, as
 * Happ applies it (the user's call, 2026-12-11: our panel sends its rules only
 * in the `routing` header, the configs themselves carry a nearly empty
 * `routing`). Pure: a config in, a new config out, the input untouched.
 *
 * What native does afterwards (xrayconf/prepare.go) shapes what is written
 * here: it replaces the inbounds with one `tun` and, when `dns.servers` is not
 * empty, appends a `dns` outbound and puts "tun, port 53 → dns" first. So no
 * inbound and no dns outbound is added here, and no rule names an inbound.
 * Native also keeps the first outbound first: traffic no rule matches goes
 * there, so that is the default [HappRoutingProfile.globalProxy] is checked
 * against.
 *
 * The rules, in order:
 *  1. the profile's own resolvers, pinned: the remote DNS server's address to
 *     the proxy, the domestic one's to direct. Xray's DNS module dials them
 *     through routing like any other traffic, and without the pin a resolver's
 *     address would take whatever list happens to match it (or the default),
 *     which can send the remote resolver past the proxy or the domestic one
 *     into it. First, so nothing below can catch them.
 *  2. the config's own rules, unchanged and in their order (2026-12-11: the
 *     panel's single bittorrent → direct). Happ's docs do not say where they
 *     go; in front, because they are narrow choices the provider made for that
 *     server, and the profile's broad lists (a `geoip:` behind which a tracker
 *     sits) would otherwise override them. A provider rule that matches
 *     everything would then hide the profile: none seen, noted here.
 *  3. the profile's lists in `RouteOrder`, each list its sites rule then its
 *     IP rule ("the app takes the first rule of routeOrder; no match, the
 *     next"; Russian docs page).
 *  4. a final catch-all only when the first outbound is not where
 *     [HappRoutingProfile.globalProxy] says unmatched traffic goes.
 *
 * FakeDNS ([HappRoutingProfile.fakeDns], or debug `xrayfakedns`): see
 * [applyFakeDns]. It is the one place this object touches an inbound.
 */
object HappRouting {
    private const val PROXY = "proxy"
    private const val DIRECT = "direct"
    private const val BLOCK = "block"

    // Not proxies: what a provider's config carries beside its proxy.
    private val NOT_PROXY = setOf("freedom", "blackhole", "dns", "loopback")

    /**
     * [profile] applied to [config]; [config] itself is not changed. [fakeDns]:
     * with Xray's fakedns ([applyFakeDns]); [ipv6]: the TUN carries IPv6, so
     * the fake pool has an IPv6 part too.
     */
    fun apply(config: JSONObject, profile: HappRoutingProfile, fakeDns: Boolean = profile.fakeDns, ipv6: Boolean = false): JSONObject {
        val cfg = JSONObject(config.toString())
        val outbounds = cfg.optJSONArray("outbounds") ?: return cfg
        if (outbounds.length() == 0) return cfg

        val needDirect = Category.DIRECT.let { profile.sites(it).isNotEmpty() || profile.ips(it).isNotEmpty() } ||
            !profile.globalProxy || profile.domesticDns != null
        val needBlock = profile.blockSites.isNotEmpty() || profile.blockIp.isNotEmpty()
        val proxyTag = proxyTag(outbounds)
        val directTag = if (needDirect) outboundTag(outbounds, DIRECT, "freedom") else null
        val blockTag = if (needBlock) outboundTag(outbounds, BLOCK, "blackhole") else null
        val firstTag = outbounds.optJSONObject(0)?.optString("tag")

        val rules = JSONArray()
        // 1. The resolvers' own addresses.
        val pinnedIps = mutableSetOf<String>()
        profile.remoteDns?.let { pinResolver(rules, it, proxyTag, pinnedIps) }
        if (directTag != null) profile.domesticDns?.let { pinResolver(rules, it, directTag, pinnedIps) }

        // 2. The config's own.
        val routing = cfg.optJSONObject("routing") ?: JSONObject()
        routing.optJSONArray("rules")?.let { own -> for (i in 0 until own.length()) rules.put(own.get(i)) }

        // 3. The profile's, in its order.
        for (c in profile.routeOrder) {
            val tag = when (c) {
                Category.BLOCK -> blockTag
                Category.PROXY -> proxyTag
                Category.DIRECT -> directTag
            } ?: continue
            profile.sites(c).takeIf { it.isNotEmpty() }?.let { rules.put(rule("domain", it, tag)) }
            profile.ips(c).takeIf { it.isNotEmpty() }?.let { rules.put(rule("ip", it, tag)) }
        }

        // 4. The default.
        val defaultTag = if (profile.globalProxy) proxyTag else directTag
        if (defaultTag != null && defaultTag != firstTag)
            rules.put(JSONObject().put("type", "field").put("network", "tcp,udp").put("outboundTag", defaultTag))

        routing.put("domainStrategy", profile.domainStrategy)
        routing.put("rules", rules)
        cfg.put("routing", routing)
        cfg.put("dns", dns(cfg.optJSONObject("dns"), profile))
        if (fakeDns) applyFakeDns(cfg, ipv6)
        return cfg
    }

    // ---- FakeDNS -------------------------------------------------------------

    /** Xray's own IPv4 fake pool (features/dns/fakedns.go `FakeIPv4Pool`): 198.18.0.0/15, RFC 2544's benchmark range. */
    const val FAKE_POOL_V4 = "198.18.0.0/15"

    /** Xray's own IPv6 fake pool (`FakeIPv6Pool`). */
    const val FAKE_POOL_V6 = "2001:2::/48"

    /**
     * Fake addresses kept per pool: Xray's own default for one pool
     * (infra/conf/fakedns.go), half the /15, so a name's address is not reused
     * for another while an app may still hold it; 32768 each with two pools,
     * as Xray sizes them.
     */
    const val FAKE_POOL_SIZE = 65535
    const val FAKE_POOL_SIZE_DUAL = 32768

    private const val FAKEDNS = "fakedns"

    /**
     * Xray's fakedns on [cfg] (its dns section already the profile's), as Xray's
     * documentation lays it out (xtls.github.io/config/fakedns.html, read
     * 2026-12-11) and its source does it (the module the app links):
     *  - a top-level `fakedns` pool: [FAKE_POOL_V4] (and [FAKE_POOL_V6] only
     *    when the TUN has IPv6: an IPv6 fake address on an IPv4-only TUN would
     *    have no route). The VPN routes 0.0.0.0/0, so the pool reaches the TUN.
     *    A provider's own pool is replaced: it may lie outside what the TUN routes.
     *  - `"fakedns"` first in `dns.servers` ("place it first", the docs), the
     *    real resolvers after it. Xray skips fakedns for its own lookups
     *    (app/dns/dns.go: `!option.FakeEnable` → skip "FakeDNS"): the freedom
     *    outbound's UseIP, the `IPIfNonMatch` strategy and the DoH resolvers'
     *    names need the real ones; only queries arriving through the dns
     *    outbound (proxy/dns sets `FakeEnable: true`) get fake answers. The
     *    domestic resolver with the direct list as `domains` is still asked
     *    first for those names (sortClients puts a domain match ahead of the
     *    fallback list), so direct sites keep real addresses; `dns.hosts`
     *    answers before any server. No real resolver at all: not applied
     *    (false), since Xray could then resolve nothing itself.
     *  - sniffing with `fakedns` in `destOverride` on every inbound: native
     *    (xrayconf/prepare.go) replaces the inbounds with the tun and copies
     *    the first non-API inbound's sniffing, and a config without inbounds
     *    gets one here to carry it. `metadataOnly: false` keeps the http/tls/quic
     *    sniffers on ("only fakedns works" with it true, inbound docs);
     *    `routeOnly: false` resets the destination to the name (with it true
     *    "the proxy destination stays the IP", the fake one). Xray's dispatcher
     *    resets a destination in the fake pool whatever routeOnly says
     *    (app/dispatcher/default.go `isFakeIP`); false says so for the rest.
     *    The provider's other sniffers and exclusions stay.
     * True when applied.
     */
    internal fun applyFakeDns(cfg: JSONObject, ipv6: Boolean): Boolean {
        val dns = cfg.optJSONObject("dns") ?: return false
        val servers = dns.optJSONArray("servers") ?: return false
        val real = (0 until servers.length()).map { servers.opt(it) }.filterNot(::isFakeDnsServer)
        if (real.isEmpty()) return false
        dns.put("servers", JSONArray().put(FAKEDNS).also { a -> real.forEach { a.put(it) } })

        removeFold(cfg, FAKEDNS)
        cfg.put(
            FAKEDNS,
            if (ipv6) JSONArray()
                .put(JSONObject().put("ipPool", FAKE_POOL_V4).put("poolSize", FAKE_POOL_SIZE_DUAL))
                .put(JSONObject().put("ipPool", FAKE_POOL_V6).put("poolSize", FAKE_POOL_SIZE_DUAL))
            else JSONObject().put("ipPool", FAKE_POOL_V4).put("poolSize", FAKE_POOL_SIZE),
        )

        // Xray reads keys case-insensitively, and so does prepare.go: one spelling, ours.
        val inbounds = (keyFold(cfg, "inbounds")?.let { cfg.opt(it) } as? JSONArray)?.takeIf { it.length() > 0 }
        removeFold(cfg, "inbounds")
        val out = JSONArray()
        if (inbounds == null) {
            out.put(JSONObject().put("protocol", "tun").put("sniffing", fakeDnsSniffing(null)))
        } else {
            for (i in 0 until inbounds.length()) {
                val inbound = inbounds.opt(i)
                if (inbound is JSONObject) {
                    val own = keyFold(inbound, "sniffing")?.let { inbound.opt(it) } as? JSONObject
                    removeFold(inbound, "sniffing")
                    inbound.put("sniffing", fakeDnsSniffing(own))
                }
                out.put(inbound)
            }
        }
        cfg.put("inbounds", out)
        return true
    }

    private fun isFakeDnsServer(s: Any?): Boolean = when (s) {
        is String -> s.trim().equals(FAKEDNS, ignoreCase = true)
        is JSONObject -> s.optString("address").trim().equals(FAKEDNS, ignoreCase = true)
        else -> false
    }

    /** The provider's sniffing [own] (or prepare.go's default sniffers) with fakedns, see [applyFakeDns]. */
    private fun fakeDnsSniffing(own: JSONObject?): JSONObject {
        val s = own?.let { JSONObject(it.toString()) } ?: JSONObject()
        val dest = linkedSetOf<String>()
        when (val d = keyFold(s, "destOverride")?.let { s.opt(it) }) {
            is JSONArray -> for (i in 0 until d.length()) (d.opt(i) as? String)?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let(dest::add)
            is String -> d.split(',').map { it.trim().lowercase() }.filter { it.isNotEmpty() }.forEach(dest::add)
        }
        // Not enabled before: its destOverride said nothing; the default sniffers then.
        val enabled = keyFold(s, "enabled")?.let { s.optBoolean(it, false) } ?: false
        if (dest.isEmpty() || !enabled) dest.addAll(listOf("http", "tls", "quic"))
        if ("fakedns+others" !in dest) dest.add(FAKEDNS)
        for (k in listOf("enabled", "destOverride", "metadataOnly", "routeOnly")) removeFold(s, k)
        return s.put("enabled", true).put("destOverride", JSONArray(dest.toList()))
            .put("metadataOnly", false).put("routeOnly", false)
    }

    private fun keyFold(o: JSONObject, key: String): String? {
        if (o.has(key)) return key
        for (k in o.keys()) if (k.equals(key, ignoreCase = true)) return k
        return null
    }

    private fun removeFold(o: JSONObject, key: String) {
        val doomed = o.keys().asSequence().filter { it.equals(key, ignoreCase = true) }.toList()
        doomed.forEach(o::remove)
    }

    // ---- geo files and codes ------------------------------------------------

    /** What [applyWithFiles] made: the config, and what it could not keep. */
    class Applied(
        val config: JSONObject,
        /** Geo files the profile needed and did not get: their entries were left out. */
        val droppedFiles: Set<String>,
        /**
         * Geo files the result still reads and are not there: the config's own
         * rules need them. Xray will refuse to start; the caller should not try.
         */
        val stillMissing: Set<String>,
        /** Codes the profile names that its geo files lack, by file: their entries were left out. */
        val droppedCodes: Map<String, Set<String>> = emptyMap(),
        /** Codes the config's own rules name that the files lack: as [stillMissing]. */
        val stillMissingCodes: Map<String, Set<String>> = emptyMap(),
        /** Whether FakeDNS is in the result (asked for and a real resolver to keep behind it). */
        val fakeDns: Boolean = false,
    )

    /**
     * [profile] applied to [config] without the entries whose geo file is not
     * among [presentFiles], or whose code [codes] knows the file lacks: the
     * way to connect when a download failed (the files come from jsdelivr,
     * which some Russian networks cannot reach), or the panel's file has no
     * section for a code its profile names, rather than not at all — Xray
     * refuses the whole config for one unknown code. A file [codes] says
     * nothing of keeps all its entries (the start-time fallback is then the
     * last resort, as before 2026-12-11).
     */
    fun applyWithFiles(
        config: JSONObject,
        profile: HappRoutingProfile,
        presentFiles: Set<String>,
        codes: Map<String, XrayGeoFiles.Codes> = emptyMap(),
        fakeDns: Boolean = profile.fakeDns,
        ipv6: Boolean = false,
    ): Applied {
        val dropped = profile.geoFiles() - presentFiles
        fun lacks(file: String, code: String?) = code != null && codes[file]?.lacks(code) == true
        val droppedCodes = linkedMapOf<String, MutableSet<String>>()
        for ((file, cs) in profile.geoCodes()) {
            if (file in dropped) continue
            for (c in cs) if (lacks(file, c)) droppedCodes.getOrPut(file) { linkedSetOf() }.add(c)
        }
        val trimmed = profile.withoutGeoEntries { file, code -> file in dropped || lacks(file, code) }
        val out = apply(config, trimmed, fakeDns, ipv6)
        val stillMissingCodes = linkedMapOf<String, MutableSet<String>>()
        for ((file, cs) in requiredGeoCodes(out)) {
            if (file !in presentFiles) continue
            for (c in cs) if (lacks(file, c)) stillMissingCodes.getOrPut(file) { linkedSetOf() }.add(c)
        }
        return Applied(
            out, dropped, requiredGeoFiles(out) - presentFiles, droppedCodes, stillMissingCodes,
            fakeDns = fakeDns && out.optJSONObject("dns")?.optJSONArray("servers")?.let { isFakeDnsServer(it.opt(0)) } == true,
        )
    }

    /**
     * The geo files [config] reads: `geoip.dat` and `geosite.dat` for `geoip:`
     * and `geosite:` entries, and the file of every `ext:<file>:<tag>`, in the
     * routing rules, the DNS servers' domain and IP filters and the hosts.
     */
    fun requiredGeoFiles(config: JSONObject): Set<String> {
        val out = linkedSetOf<String>()
        forEachGeoEntry(config) { e, site -> HappRoutingProfile.geoFileOf(e, site)?.let(out::add) }
        return out
    }

    /** The geo codes [config] reads, by file, where [requiredGeoFiles] looks ([HappRoutingProfile.geoCodeOf]). */
    fun requiredGeoCodes(config: JSONObject): Map<String, Set<String>> {
        val out = linkedMapOf<String, MutableSet<String>>()
        forEachGeoEntry(config) { e, site ->
            HappRoutingProfile.geoCodeOf(e, site)?.let { (f, c) -> out.getOrPut(f) { linkedSetOf() }.add(c) }
        }
        return out
    }

    /**
     * The geo codes the configs of a subscription [body] read themselves (an
     * array of configs, or one), by file; nothing for a body that is not JSON.
     * With the profile's own ([HappRoutingProfile.geoCodes]) they make the set
     * a cut of the geo files holds ([XrayRouting.wantedCodes]): the config's
     * own rules go into the result as they are, and Xray needs their codes
     * too. Happ cuts by the profile alone (its docs: the profile must carry the
     * config's tags); a provider rule with a code outside it would refuse the
     * config there.
     */
    fun subscriptionGeoCodes(body: String): Map<String, Set<String>> {
        val text = body.trimStart('\uFEFF').trim()
        val configs = try {
            when {
                text.startsWith("[") -> JSONArray(text).let { a -> (0 until a.length()).mapNotNull { a.optJSONObject(it) } }
                text.startsWith("{") -> listOf(JSONObject(text))
                else -> emptyList()
            }
        } catch (_: org.json.JSONException) {
            emptyList()
        }
        return mergeCodes(configs.map(::requiredGeoCodes))
    }

    /** The union of [maps], file by file. */
    fun mergeCodes(maps: List<Map<String, Set<String>>>): Map<String, Set<String>> {
        val out = linkedMapOf<String, MutableSet<String>>()
        for (m in maps) for ((f, cs) in m) out.getOrPut(f) { linkedSetOf() }.addAll(cs)
        return out
    }

    private fun forEachGeoEntry(config: JSONObject, fn: (entry: String, site: Boolean) -> Unit) {
        fun scan(v: Any?, site: Boolean) {
            when (v) {
                is String -> fn(v.trim(), site)
                is JSONArray -> for (i in 0 until v.length()) scan(v.opt(i), site)
            }
        }
        config.optJSONObject("routing")?.optJSONArray("rules")?.let { rules ->
            for (i in 0 until rules.length()) {
                val r = rules.optJSONObject(i) ?: continue
                scan(r.opt("domain"), site = true)
                scan(r.opt("domains"), site = true)
                scan(r.opt("ip"), site = false)
                scan(r.opt("source"), site = false)
                scan(r.opt("sourceIP"), site = false)
            }
        }
        config.optJSONObject("dns")?.let { dns ->
            dns.optJSONArray("servers")?.let { servers ->
                for (i in 0 until servers.length()) {
                    val s = servers.optJSONObject(i) ?: continue
                    scan(s.opt("domains"), site = true)
                    scan(s.opt("expectIPs"), site = false)
                    scan(s.opt("expectedIPs"), site = false)
                    scan(s.opt("unexpectedIPs"), site = false)
                }
            }
            dns.optJSONObject("hosts")?.let { hosts -> for (k in hosts.keys()) scan(k, site = true) }
        }
    }

    private fun rule(field: String, entries: List<String>, tag: String): JSONObject =
        JSONObject().put("type", "field").put(field, JSONArray(entries)).put("outboundTag", tag)

    /**
     * The rules that send resolver [d] to [tag]: its IP, the DoH URL's host if
     * that is an IP, or `full:<host>` if it is a name. An address pinned once
     * (the same IP for both) stays with the first, the remote one.
     */
    private fun pinResolver(rules: JSONArray, d: DnsServer, tag: String, pinned: MutableSet<String>) {
        val ips = mutableListOf<String>()
        var name: String? = null
        d.ip?.let { if (pinned.add(it)) ips.add(it) }
        d.domain?.let(HappRoutingProfile::hostOf)?.let { host ->
            if (HappRoutingProfile.isIpLiteral(host)) {
                if (pinned.add(host)) ips.add(host)
            } else if (pinned.add(host.lowercase())) {
                name = host
            }
        }
        if (ips.isNotEmpty()) rules.put(rule("ip", ips, tag))
        name?.let { rules.put(rule("domain", listOf("full:$it"), tag)) }
    }

    /** What Xray dials for [d]: the DoH URL, or the IP for DoU (port 53). */
    private fun address(d: DnsServer): String? = when (d.type) {
        DnsServer.Type.DOH -> d.domain
        DnsServer.Type.DOU -> d.ip
    }

    /**
     * The `dns` section: the config's own with its servers replaced and the
     * profile's hosts merged over its own; other keys (queryStrategy, …) kept.
     *
     *  - The remote resolver first, with no domains: every name not on the
     *    direct list goes to it, through the proxy. With none in the profile,
     *    the config's own servers keep that place.
     *  - The domestic resolver with the direct list's sites as `domains` and
     *    `skipFallback`: it answers those, and nothing else falls back to it,
     *    so names of proxied traffic never reach a domestic resolver. The same
     *    whatever GlobalProxy says: Happ's docs are silent, and this is the
     *    choice that leaks least. No `expectIPs`: the direct sites go direct by
     *    their domain rule whatever IP they get, so filtering answers buys
     *    nothing but a second query, and DirectIp (`geoip:private`) is a
     *    routing list, not an answer filter.
     *  - Hosts: the config's, then the profile's `DnsHosts` over them, then
     *    each DoH resolver's host name to its `DNSIP` unless already there:
     *    the IP Happ keeps "to avoid problems finding the DNS server itself".
     */
    private fun dns(own: JSONObject?, profile: HappRoutingProfile): JSONObject {
        val dns = own?.let { JSONObject(it.toString()) } ?: JSONObject()
        val servers = JSONArray()
        val remote = profile.remoteDns?.let(::address)
        if (remote != null) {
            servers.put(JSONObject().put("address", remote))
        } else {
            own?.optJSONArray("servers")?.let { s -> for (i in 0 until s.length()) servers.put(s.get(i)) }
        }
        profile.domesticDns?.let(::address)?.let { domestic ->
            val server = JSONObject().put("address", domestic)
            if (servers.length() == 0) {
                // No other resolver at all: this one answers everything rather
                // than nothing.
                servers.put(server)
            } else if (profile.directSites.isNotEmpty()) {
                servers.put(server.put("domains", JSONArray(profile.directSites)).put("skipFallback", true))
            }
        }
        if (servers.length() > 0) dns.put("servers", servers) else dns.remove("servers")

        val hosts = dns.optJSONObject("hosts") ?: JSONObject()
        profile.dnsHosts.forEach { (k, v) -> hosts.put(k, v) }
        for (d in listOfNotNull(profile.remoteDns, profile.domesticDns)) {
            val ip = d.ip ?: continue
            val host = d.domain?.let(HappRoutingProfile::hostOf) ?: continue
            if (!HappRoutingProfile.isIpLiteral(host) && !hosts.has(host)) hosts.put(host, ip)
        }
        if (hosts.length() > 0) dns.put("hosts", hosts) else dns.remove("hosts")
        return dns
    }

    /**
     * The proxy: the outbound tagged "proxy", else the first one that is not
     * freedom/blackhole/dns/loopback, else the first; tagged here if it had no
     * tag, since a rule can only name a tag.
     */
    private fun proxyTag(outbounds: JSONArray): String {
        findTag(outbounds, PROXY)?.let { return it }
        var index = 0
        for (i in 0 until outbounds.length()) {
            val o = outbounds.optJSONObject(i) ?: continue
            if (o.optString("tag") == DIRECT || o.optString("tag") == BLOCK) continue
            if (o.optString("protocol").lowercase() !in NOT_PROXY) {
                index = i
                break
            }
        }
        return ensureTag(outbounds, index, PROXY)
    }

    /**
     * The outbound tagged [tag], else the first of [protocol] (tagged here if
     * it had no tag), else a new one of [protocol] appended — appended, never
     * put in front, because the first outbound is the default route.
     */
    private fun outboundTag(outbounds: JSONArray, tag: String, protocol: String): String {
        findTag(outbounds, tag)?.let { return it }
        // An outbound under another role's name has that role, whatever its protocol.
        val otherRoles = setOf(PROXY, DIRECT, BLOCK) - tag
        for (i in 0 until outbounds.length()) {
            val o = outbounds.optJSONObject(i) ?: continue
            if (o.optString("tag") in otherRoles) continue
            if (o.optString("protocol").equals(protocol, ignoreCase = true)) return ensureTag(outbounds, i, tag)
        }
        val fresh = uniqueTag(outbounds, tag)
        outbounds.put(JSONObject().put("protocol", protocol).put("tag", fresh))
        return fresh
    }

    private fun findTag(outbounds: JSONArray, tag: String): String? {
        for (i in 0 until outbounds.length())
            if (outbounds.optJSONObject(i)?.optString("tag") == tag) return tag
        return null
    }

    private fun ensureTag(outbounds: JSONArray, index: Int, base: String): String {
        val o = outbounds.optJSONObject(index) ?: return base
        o.optString("tag").takeIf { it.isNotEmpty() }?.let { return it }
        val tag = uniqueTag(outbounds, base)
        o.put("tag", tag)
        return tag
    }

    private fun uniqueTag(outbounds: JSONArray, base: String): String {
        val taken = (0 until outbounds.length()).mapNotNull { outbounds.optJSONObject(it)?.optString("tag") }.toSet()
        if (base !in taken) return base
        var n = 2
        while ("$base-$n" in taken) n++
        return "$base-$n"
    }
}
