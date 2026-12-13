/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.regex.Pattern
import java.util.regex.PatternSyntaxException

/**
 * A Happ routing profile: the routing rules a panel hands out beside its Xray
 * JSON subscription, in the response header `routing: happ://routing/add/<b64>`
 * (or `onadd`). The user's call of 2026-12-11: the app applies it itself, as
 * Happ does ([HappRouting]), with the geo files it names ([XrayGeoFiles]).
 *
 * Reference: Happ's developer docs, "Routing" (www.happ.su/main/dev-docs/routing,
 * English and Russian pages, read 2026-12-11) and its link generator
 * (routing.happ.su). Where they are silent the choice is written next to the
 * field below.
 *
 * Everything here is pure, so the JVM tests pin it. The header's payload is the
 * panel's to choose and never reaches an exception message or a [toString]
 * beyond the field values a log may show ([summary]).
 */
data class HappRoutingProfile(
    /** `Name`: Happ overwrites a profile of the same name; for us, a label for logs. */
    val name: String,
    /**
     * `GlobalProxy`: true sends traffic no rule matched through the proxy, false
     * sends it direct ("это также определяет выход по умолчанию", the Russian
     * page). Happ's default is true.
     */
    val globalProxy: Boolean,
    /** `RouteOrder`: which list is checked first; the first that matches wins. */
    val routeOrder: List<Category>,
    /** `RemoteDNS*`: the resolver for everything but the direct list, reached through the proxy. */
    val remoteDns: DnsServer?,
    /** `DomesticDNS*`: the resolver for the direct list's domains, reached directly. */
    val domesticDns: DnsServer?,
    /** `Geoipurl`: where `geoip.dat` comes from; https only. */
    val geoipUrl: String?,
    /** `Geositeurl`: where `geosite.dat` comes from; https only. */
    val geositeUrl: String?,
    /**
     * `LastUpdated`: unix time of the last change of the profile or its geo
     * files; a newer value means "download the geo files again". Null when the
     * profile has none (Happ's own example sends "").
     */
    val lastUpdated: Long?,
    /** `DnsHosts`: name → IP, written into Xray's `dns.hosts` ("works like the hosts file"). */
    val dnsHosts: Map<String, String>,
    val directSites: List<String>,
    val directIp: List<String>,
    val proxySites: List<String>,
    val proxyIp: List<String>,
    val blockSites: List<String>,
    val blockIp: List<String>,
    /** `DomainStrategy`: AsIs, IPIfNonMatch or IPOnDemand, as Xray spells them. */
    val domainStrategy: String,
    /**
     * `FakeDNS`: "подмена реального IP-адреса виртуальным" (the Russian page):
     * names resolve to addresses of a fake pool inside Xray, so the system's
     * DNS never sees them and Xray routes by name. Applied with Xray's
     * fakedns by [HappRouting.apply]; debug `xrayfakedns` overrides it.
     */
    val fakeDns: Boolean,
    /**
     * `UseChunkFiles`: Happ cuts the sections the profile uses out of the geo
     * files and hands the core the cut copies, so that the core does not die at
     * start under iOS's 50 MB limit. It changes nothing about the download;
     * applied by [XrayGeoFiles] (the cut Xray loads, the originals kept beside it).
     */
    val useChunkFiles: Boolean,
    /**
     * How many entries the parse dropped as unusable (a non-string, a bad IP, a
     * path in `ext:`…), for a log line: a profile is applied without them
     * rather than refused for one typo, as Happ falls back to defaults "for
     * missing or invalid parameters".
     */
    val droppedEntries: Int = 0,
) {
    /** The three outbounds a profile routes to, by Happ's names. */
    enum class Category(val word: String) {
        BLOCK("block"),
        PROXY("proxy"),
        DIRECT("direct"),
    }

    /** A resolver of the profile. */
    data class DnsServer(val type: Type, val domain: String?, val ip: String?) {
        /** Happ offers DoH and DoU only (routing.happ.su: "Choose DoH … or DoU"); DoT is not offered. */
        enum class Type(val word: String) {
            DOH("DoH"),
            DOU("DoU"),
        }
    }

    /** The sites list of [c]. */
    fun sites(c: Category): List<String> = when (c) {
        Category.BLOCK -> blockSites
        Category.PROXY -> proxySites
        Category.DIRECT -> directSites
    }

    /** The IP list of [c]. */
    fun ips(c: Category): List<String> = when (c) {
        Category.BLOCK -> blockIp
        Category.PROXY -> proxyIp
        Category.DIRECT -> directIp
    }

    /**
     * The geo files the profile's entries read (`geoip.dat`, `geosite.dat`, and
     * the file of every `ext:<file>:<tag>`).
     */
    fun geoFiles(): Set<String> {
        val out = linkedSetOf<String>()
        for (e in allSiteEntries() + dnsHosts.keys) geoFileOf(e, site = true)?.let(out::add)
        for (e in directIp + proxyIp + blockIp) geoFileOf(e, site = false)?.let(out::add)
        return out
    }

    /**
     * This profile without the entries that read one of [missingFiles]: the way
     * to apply the rest when a geo file could not be had (jsdelivr unreachable
     * on the network, see [XrayGeoFiles]). Xray refuses to start on a rule whose
     * file is absent, so such a rule cannot simply stay in.
     */
    fun withoutGeoFiles(missingFiles: Set<String>): HappRoutingProfile =
        if (missingFiles.isEmpty()) this else withoutGeoEntries { file, _ -> file in missingFiles }

    /**
     * The geo codes the profile's entries read, by file, as Xray looks them up
     * ([geoCodeOf]): what a cut of the geo files must hold for this profile.
     */
    fun geoCodes(): Map<String, Set<String>> {
        val out = linkedMapOf<String, MutableSet<String>>()
        for (e in allSiteEntries() + dnsHosts.keys) geoCodeOf(e, site = true)?.let { (f, c) -> out.getOrPut(f) { linkedSetOf() }.add(c) }
        for (e in directIp + proxyIp + blockIp) geoCodeOf(e, site = false)?.let { (f, c) -> out.getOrPut(f) { linkedSetOf() }.add(c) }
        return out
    }

    /**
     * This profile without the geo entries [drop] names, given each entry's
     * file and code (null: none Xray would look up). Entries that read no geo
     * file stay.
     */
    fun withoutGeoEntries(drop: (file: String, code: String?) -> Boolean): HappRoutingProfile {
        fun keep(e: String, site: Boolean): Boolean {
            val file = geoFileOf(e, site) ?: return true
            return !drop(file, geoCodeOf(e, site)?.second)
        }
        fun keepSite(e: String) = keep(e, site = true)
        fun keepIp(e: String) = keep(e, site = false)
        return copy(
            dnsHosts = dnsHosts.filterKeys(::keepSite),
            directSites = directSites.filter(::keepSite),
            directIp = directIp.filter(::keepIp),
            proxySites = proxySites.filter(::keepSite),
            proxyIp = proxyIp.filter(::keepIp),
            blockSites = blockSites.filter(::keepSite),
            blockIp = blockIp.filter(::keepIp),
        )
    }

    private fun allSiteEntries() = directSites + proxySites + blockSites

    /** The profile as Happ's JSON (canonical values), to keep next to the cached subscription. */
    fun toJson(): String {
        val o = JSONObject()
        o.put("Name", name)
        o.put("GlobalProxy", globalProxy)
        o.put("RouteOrder", routeOrder.joinToString("-") { it.word })
        remoteDns?.let { putDns(o, "Remote", it) }
        domesticDns?.let { putDns(o, "Domestic", it) }
        geoipUrl?.let { o.put("Geoipurl", it) }
        geositeUrl?.let { o.put("Geositeurl", it) }
        lastUpdated?.let { o.put("LastUpdated", it) }
        o.put("DnsHosts", JSONObject().also { h -> dnsHosts.forEach { (k, v) -> h.put(k, v) } })
        o.put("DirectSites", JSONArray(directSites))
        o.put("DirectIp", JSONArray(directIp))
        o.put("ProxySites", JSONArray(proxySites))
        o.put("ProxyIp", JSONArray(proxyIp))
        o.put("BlockSites", JSONArray(blockSites))
        o.put("BlockIp", JSONArray(blockIp))
        o.put("DomainStrategy", domainStrategy)
        o.put("FakeDNS", fakeDns)
        o.put("UseChunkFiles", useChunkFiles)
        return o.toString()
    }

    /** A line safe for the log: names and counts, no list entry, no URL. */
    fun summary(): String =
        "\"${name.take(40)}\", global proxy $globalProxy, order ${routeOrder.joinToString("-") { it.word }}, " +
            "direct ${directSites.size}+${directIp.size}, proxy ${proxySites.size}+${proxyIp.size}, " +
            "block ${blockSites.size}+${blockIp.size}, hosts ${dnsHosts.size}, $domainStrategy" +
            (if (droppedEntries > 0) ", $droppedEntries entr${if (droppedEntries == 1) "y" else "ies"} dropped" else "")

    // The payload carries the panel's rules; a data class's toString would
    // print every entry into whatever logs the object.
    override fun toString(): String = "HappRoutingProfile(${summary()})"

    companion object {
        /** The cap on the decoded profile: a real one is a few hundred bytes (2026-12-11). */
        const val MAX_DECODED_BYTES = 64 * 1024

        /** The cap on one list's entries; a profile past it is not one we trust. */
        const val MAX_ENTRIES = 2048

        /** The cap on one entry's length (a long `regexp:` still fits). */
        const val MAX_ENTRY_LENGTH = 512

        /** The cap on `DnsHosts`. */
        const val MAX_HOSTS = 256

        const val MAX_NAME_LENGTH = 128
        const val MAX_URL_LENGTH = 2048

        /** Happ's generator default; the order seen live on 2026-12-11. */
        val DEFAULT_ORDER = listOf(Category.BLOCK, Category.PROXY, Category.DIRECT)

        const val DEFAULT_DOMAIN_STRATEGY = "IPIfNonMatch"
        private val DOMAIN_STRATEGIES = listOf("AsIs", "IPIfNonMatch", "IPOnDemand")

        private const val SCHEME = "happ://routing/"
        private val VERBS = listOf("add/", "onadd/")

        /**
         * The profile in the `routing` header's [value], or null for anything
         * else: another link, broken base64, a body past [MAX_DECODED_BYTES],
         * not UTF-8, not a JSON object, a list past [MAX_ENTRIES]. Never throws.
         *
         * Both verbs give the same profile. In Happ `add` adds it to the list
         * (the first one becoming active once its geo files are downloaded) and
         * `onadd` adds and activates it at once; a JSON subscription has at most
         * one profile, so for us there is nothing to choose between, and the
         * caller applies it once its geo files are there either way.
         */
        fun fromHeader(value: String?): HappRoutingProfile? {
            val b64 = payloadOf(value) ?: return null
            val bytes = decodeBase64(b64, MAX_DECODED_BYTES) ?: return null
            val text = try {
                Charsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString()
            } catch (_: CharacterCodingException) {
                return null
            }
            return fromJson(text)
        }

        /**
         * True for `happ://routing/off`: Happ's link that turns routing off. A
         * panel that sends it means "no profile"; the caller drops a stored one.
         */
        fun headerTurnsOff(value: String?): Boolean =
            value?.trim()?.trimEnd('/')?.equals(SCHEME + "off", ignoreCase = true) == true

        /** The profile in [json] (Happ's keys, as [toJson] writes them), or null. Never throws. */
        fun fromJson(json: String?): HappRoutingProfile? {
            if (json == null || json.length > MAX_DECODED_BYTES) return null
            val o = try {
                JSONObject(json)
            } catch (_: JSONException) {
                return null
            } catch (_: RuntimeException) {
                return null
            } catch (_: StackOverflowError) {
                // 64 KiB of '[' nests deeper than the parser's recursion goes.
                return null
            }
            return try {
                parse(o)
            } catch (_: JSONException) {
                null
            } catch (_: RuntimeException) {
                null
            }
        }

        private fun payloadOf(value: String?): String? {
            val v = value?.trim() ?: return null
            if (!v.regionMatches(0, SCHEME, 0, SCHEME.length, ignoreCase = true)) return null
            val rest = v.substring(SCHEME.length)
            val verb = VERBS.firstOrNull { rest.regionMatches(0, it, 0, it.length, ignoreCase = true) } ?: return null
            // A panel that percent-encodes the link turns the padding and the
            // standard alphabet's +/ into escapes; nothing else may appear.
            return rest.substring(verb.length).trimEnd('/')
                .replace("%3D", "=", ignoreCase = true)
                .replace("%2B", "+", ignoreCase = true)
                .replace("%2F", "/", ignoreCase = true)
                .takeIf { it.isNotEmpty() }
        }

        /**
         * [s] decoded from base64, the standard or the URL-safe alphabet, with or
         * without padding, line breaks ignored; null if malformed or past [cap]
         * bytes. Ours, not java.util.Base64: that one is API 26 and minSdk is 24.
         */
        internal fun decodeBase64(s: String, cap: Int): ByteArray? {
            // Checked before the copy: 4 characters per 3 bytes, line breaks aside.
            if (s.length > (cap / 3 + 2) * 4 * 2) return null
            val chars = StringBuilder(s.length)
            for (c in s) if (c != '\n' && c != '\r' && c != ' ' && c != '\t') chars.append(c)
            var end = chars.length
            var pad = 0
            while (end > 0 && chars[end - 1] == '=') {
                end--
                pad++
            }
            if (pad > 2 || (pad > 0 && chars.length % 4 != 0)) return null
            if (end % 4 == 1) return null
            val outLen = end / 4 * 3 + when (end % 4) {
                2 -> 1
                3 -> 2
                else -> 0
            }
            if (outLen > cap) return null
            val out = ByteArray(outLen)
            var acc = 0
            var bits = 0
            var o = 0
            for (i in 0 until end) {
                val d = when (val c = chars[i]) {
                    in 'A'..'Z' -> c - 'A'
                    in 'a'..'z' -> c - 'a' + 26
                    in '0'..'9' -> c - '0' + 52
                    '+', '-' -> 62
                    '/', '_' -> 63
                    else -> return null
                }
                acc = (acc shl 6) or d
                bits += 6
                if (bits >= 8) {
                    bits -= 8
                    out[o++] = (acc shr bits).toByte()
                    acc = acc and ((1 shl bits) - 1)
                }
            }
            return out
        }

        private fun parse(o: JSONObject): HappRoutingProfile? {
            val dropped = intArrayOf(0)
            fun list(key: String, site: Boolean): List<String>? {
                val v = o.opt(key) ?: return emptyList()
                if (v == JSONObject.NULL) return emptyList()
                if (v !is JSONArray) {
                    dropped[0]++
                    return emptyList()
                }
                if (v.length() > MAX_ENTRIES) return null
                val out = ArrayList<String>(v.length())
                for (i in 0 until v.length()) {
                    val e = (v.opt(i) as? String)?.trim()
                    when {
                        e == null -> dropped[0]++
                        e.isEmpty() || e in out -> {}
                        if (site) validSite(e) else validIpEntry(e) -> out.add(e)
                        else -> dropped[0]++
                    }
                }
                return out
            }
            val directSites = list("DirectSites", site = true) ?: return null
            val directIp = list("DirectIp", site = false) ?: return null
            val proxySites = list("ProxySites", site = true) ?: return null
            val proxyIp = list("ProxyIp", site = false) ?: return null
            val blockSites = list("BlockSites", site = true) ?: return null
            val blockIp = list("BlockIp", site = false) ?: return null

            val hosts = linkedMapOf<String, String>()
            when (val h = o.opt("DnsHosts")) {
                null, JSONObject.NULL -> {}
                is JSONObject -> {
                    if (h.length() > MAX_HOSTS) return null
                    for (k in h.keys()) {
                        val key = k.trim()
                        val ip = (h.opt(k) as? String)?.trim()
                        if (validSite(key) && ip != null && isIpLiteral(ip)) hosts[key] = ip else dropped[0]++
                    }
                }
                else -> dropped[0]++
            }

            fun url(key: String): String? {
                val u = (o.opt(key) as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
                return u.takeIf { isHttpsUrl(it) } ?: run { dropped[0]++; null }
            }

            return HappRoutingProfile(
                name = (o.opt("Name") as? String).orEmpty().filter { it >= ' ' && it != '\u007f' }.trim().take(MAX_NAME_LENGTH),
                globalProxy = bool(o.opt("GlobalProxy")) ?: true,
                routeOrder = parseOrder(o.opt("RouteOrder") as? String) ?: DEFAULT_ORDER,
                remoteDns = dns(o, "Remote", dropped),
                domesticDns = dns(o, "Domestic", dropped),
                geoipUrl = url("Geoipurl"),
                geositeUrl = url("Geositeurl"),
                lastUpdated = unixTime(o.opt("LastUpdated")),
                dnsHosts = hosts,
                directSites = directSites,
                directIp = directIp,
                proxySites = proxySites,
                proxyIp = proxyIp,
                blockSites = blockSites,
                blockIp = blockIp,
                domainStrategy = (o.opt("DomainStrategy") as? String)?.trim()
                    ?.let { s -> DOMAIN_STRATEGIES.firstOrNull { it.equals(s, ignoreCase = true) } }
                    ?: DEFAULT_DOMAIN_STRATEGY,
                fakeDns = bool(o.opt("FakeDNS")) ?: false,
                useChunkFiles = bool(o.opt("UseChunkFiles")) ?: true,
                droppedEntries = dropped[0],
            )
        }

        /**
         * `RouteOrder`: the docs name only "block-proxy-direct"; the generator
         * offers all six orders of the three lists. Taken as any permutation of
         * the three words joined by '-' (case and spaces ignored); anything else
         * is the default order.
         */
        internal fun parseOrder(s: String?): List<Category>? {
            val words = s?.split('-')?.map { it.trim().lowercase() } ?: return null
            val order = words.map { w -> Category.entries.firstOrNull { it.word == w } ?: return null }
            return order.takeIf { it.size == 3 && it.toSet().size == 3 }
        }

        /**
         * A resolver from `<prefix>DNSType/Domain/IP`. DoH needs an https
         * `Domain`; without a usable one the server falls back to DoU on the IP
         * (Happ fills invalid parameters from its defaults, whose type is DoU).
         * DoU needs the IP. Neither: no server, and the config's own stay.
         */
        private fun dns(o: JSONObject, prefix: String, dropped: IntArray): DnsServer? {
            val typeWord = (o.opt("${prefix}DNSType") as? String)?.trim()
            val domain = (o.opt("${prefix}DNSDomain") as? String)?.trim()?.takeIf { it.isNotEmpty() }
            val ipRaw = (o.opt("${prefix}DNSIP") as? String)?.trim()?.takeIf { it.isNotEmpty() }
            val ip = ipRaw?.takeIf { isIpLiteral(it) }
            if (ipRaw != null && ip == null) dropped[0]++
            val goodDomain = domain?.takeIf { isHttpsUrl(it) }
            if (domain != null && goodDomain == null) dropped[0]++
            val type = DnsServer.Type.entries.firstOrNull { it.word.equals(typeWord, ignoreCase = true) } ?: DnsServer.Type.DOU
            return when {
                type == DnsServer.Type.DOH && goodDomain != null -> DnsServer(DnsServer.Type.DOH, goodDomain, ip)
                ip != null -> DnsServer(DnsServer.Type.DOU, null, ip)
                else -> null
            }
        }

        /** A JSON boolean, or Happ's string form "true"/"false" (its docs' examples). */
        private fun bool(v: Any?): Boolean? = when (v) {
            is Boolean -> v
            is String -> when (v.trim().lowercase()) {
                "true" -> true
                "false" -> false
                else -> null
            }
            else -> null
        }

        /** A number or a numeric string; "" (Happ's example) and anything else is none. */
        private fun unixTime(v: Any?): Long? {
            val n = when (v) {
                is Int -> v.toLong()
                is Long -> v
                is Number -> v.toDouble().takeIf { it.isFinite() && it == Math.floor(it) }?.toLong()
                is String -> v.trim().toLongOrNull()
                else -> null
            }
            return n?.takeIf { it >= 0 }
        }

        internal fun isHttpsUrl(s: String): Boolean {
            if (s.length > MAX_URL_LENGTH || !s.startsWith("https://", ignoreCase = true)) return false
            if (s.any { it <= ' ' || it == '\u007f' }) return false
            val host = hostOf(s) ?: return false
            return host.isNotEmpty()
        }

        /** The host of an https URL (no brackets on IPv6), or null. */
        internal fun hostOf(url: String): String? {
            if (!url.startsWith("https://", ignoreCase = true)) return null
            val rest = url.substring(8)
            val authority = rest.substringBefore('/').substringBefore('?').substringBefore('#')
            if (authority.contains('@')) return null
            if (authority.startsWith("[")) {
                val end = authority.indexOf(']')
                if (end < 0) return null
                val h = authority.substring(1, end)
                return h.takeIf { isIpv6(it) }
            }
            val host = authority.substringBefore(':')
            val port = authority.substringAfter(':', "")
            if (authority.contains(':') && (port.toIntOrNull() ?: return null) !in 1..65535) return null
            if (host.isEmpty() || !host.all { it.isLetterOrDigit() && it.code < 128 || it == '.' || it == '-' }) return null
            return host
        }

        // ---- entries --------------------------------------------------------

        private val TAG_RE = Pattern.compile("[A-Za-z0-9!@_.\\-]+")
        private val FILE_RE = Pattern.compile("[A-Za-z0-9_\\-][A-Za-z0-9_.\\-]*")

        /**
         * A sites entry Xray takes (infra/conf/router.go `parseDomainRule`):
         * `geosite:`, `ext:<file>:<tag>`, `regexp:`, `domain:`, `full:`,
         * `keyword:`, `dotless:`, or a plain string (a substring match).
         * Refused: whitespace and control characters, an `ext:` file that is a
         * path (Xray reads it from its asset directory: `../` would leave it),
         * a regexp Java cannot compile (Go's RE2 is stricter still; such an
         * entry would stop Xray at start, not only miss).
         */
        internal fun validSite(e: String): Boolean {
            if (e.isEmpty() || e.length > MAX_ENTRY_LENGTH) return false
            if (e.any { it <= ' ' || it == '\u007f' }) return false
            val lower = e.lowercase()
            return when {
                lower.startsWith("geosite:") -> TAG_RE.matcher(e.substring(8)).matches()
                lower.startsWith("ext:") -> extFile(e) != null
                lower.startsWith("regexp:") -> e.length > 7 && try {
                    Pattern.compile(e.substring(7))
                    true
                } catch (_: PatternSyntaxException) {
                    false
                }
                lower.startsWith("domain:") || lower.startsWith("full:") ||
                    lower.startsWith("keyword:") || lower.startsWith("dotless:") -> e.substringAfter(':').isNotEmpty()
                else -> true
            }
        }

        /** An IP list entry: `geoip:[!]tag`, `ext:<file>:<tag>`, an IP or a CIDR. */
        internal fun validIpEntry(e: String): Boolean {
            if (e.isEmpty() || e.length > MAX_ENTRY_LENGTH) return false
            val lower = e.lowercase()
            return when {
                lower.startsWith("geoip:") -> TAG_RE.matcher(e.substring(6)).matches()
                lower.startsWith("ext:") -> extFile(e) != null
                else -> isCidrOrIp(e)
            }
        }

        /** The file of an `ext:<file>:<tag>` entry, or null when it is no such entry or the file is a path. */
        internal fun extFile(e: String): String? {
            if (!e.startsWith("ext:", ignoreCase = true)) return null
            val rest = e.substring(4)
            val file = rest.substringBefore(':')
            val tag = rest.substringAfter(':', "")
            if (file.isEmpty() || tag.isEmpty() || file == "." || file == "..") return null
            if (!FILE_RE.matcher(file).matches() || !TAG_RE.matcher(tag).matches()) return null
            return file
        }

        /** The geo file entry [e] reads, or null for one that reads none. */
        internal fun geoFileOf(e: String, site: Boolean): String? {
            val lower = e.lowercase()
            return when {
                site && lower.startsWith("geosite:") -> XrayGeoFiles.GEOSITE
                !site && lower.startsWith("geoip:") -> XrayGeoFiles.GEOIP
                lower.startsWith("ext:") -> extFile(e)
                else -> null
            }
        }

        /**
         * The geo file and the code entry [e] makes Xray look up, or null for
         * an entry that reads no geo file. As Xray parses it
         * (common/geodata/rule_parser.go, 2026-12-11): a sites entry's code is
         * the part before the first `@` (the rest are attributes, filtered after
         * the entry is loaded); an IP entry's code loses its leading `!`s
         * (reverse match) but keeps any `@`; either is upper-cased
         * (`strings.ToUpper`) and must equal the file's code byte for byte.
         */
        internal fun geoCodeOf(e: String, site: Boolean): Pair<String, String>? {
            val file = geoFileOf(e, site) ?: return null
            val lower = e.lowercase()
            val rest = when {
                site && lower.startsWith("geosite:") -> e.substring(8)
                !site && lower.startsWith("geoip:") -> e.substring(6)
                else -> e.substring(4).substringAfter(':', "")
            }
            val code = if (site) rest.substringBefore('@') else rest.trimStart('!')
            if (code.isEmpty()) return null
            return file to code.uppercase(java.util.Locale.ROOT)
        }

        internal fun isCidrOrIp(s: String): Boolean {
            val slash = s.indexOf('/')
            if (slash < 0) return isIpLiteral(s)
            val ip = s.substring(0, slash)
            val bits = s.substring(slash + 1).takeIf { b -> b.isNotEmpty() && b.all { it.isDigit() } && b.length <= 3 }
                ?.toInt() ?: return false
            return when {
                isIpv4(ip) -> bits <= 32
                isIpv6(ip) -> bits <= 128
                else -> false
            }
        }

        /** An IPv4 or IPv6 literal, checked by hand: InetAddress would resolve a name. */
        fun isIpLiteral(s: String): Boolean = isIpv4(s) || isIpv6(s)

        internal fun isIpv4(s: String): Boolean {
            val parts = s.split('.')
            if (parts.size != 4) return false
            return parts.all { p ->
                p.isNotEmpty() && p.length <= 3 && p.all { it in '0'..'9' } &&
                    (p.length == 1 || p[0] != '0') && p.toInt() <= 255
            }
        }

        internal fun isIpv6(s: String): Boolean {
            if (s.length < 2 || s.length > 45 || !s.contains(':')) return false
            val halves = s.split("::")
            if (halves.size > 2) return false
            fun groups(h: String): List<String>? = if (h.isEmpty()) emptyList() else h.split(':')
            val head = groups(halves[0]) ?: return false
            val tail = if (halves.size == 2) groups(halves[1]) ?: return false else emptyList()
            val all = head + tail
            var units = 0
            for ((i, g) in all.withIndex()) {
                if (i == all.lastIndex && g.contains('.')) {
                    if (!isIpv4(g)) return false
                    units += 2
                } else {
                    if (g.isEmpty() || g.length > 4 || !g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
                    units += 1
                }
            }
            return if (halves.size == 2) units <= 7 else units == 8
        }

        private fun putDns(o: JSONObject, prefix: String, d: DnsServer) {
            o.put("${prefix}DNSType", d.type.word)
            d.domain?.let { o.put("${prefix}DNSDomain", it) }
            d.ip?.let { o.put("${prefix}DNSIP", it) }
        }
    }
}
