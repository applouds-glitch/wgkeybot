/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.json.JSONObject
import java.io.File
import java.net.URI

/**
 * The knobs of a VLESS (Xray-core) connect, and in a debug build their
 * overrides from `files/ab.txt` (the file [com.wireguard.android.turn.BenchOverrides]
 * reads).
 *
 * WHY. Xray-core (VLESS + XHTTP from a Happ-style JSON subscription) started on
 * 2026-12-11 as a prototype switched on by these keys alone. Since then the user
 * picks VLESS on the main screen ([ProtocolChoice]) and the subscription URL
 * comes from our API; the keys stayed for benches. They never switch a connect
 * to Xray by themselves: the choice on the screen does. A release never reads
 * the file ([load] returns null first) and runs with [NONE].
 *
 * Keys (`key=value`; others are ignored, a malformed value takes the default):
 *  - `xraysub`      — a subscription URL, https only, in place of the API's
 *  - `xrayfile`     — a file name inside the app's files dir holding the
 *                     subscription body, instead of the network; wins over `xraysub`.
 *                     Either one makes VLESS available without the API's URL
 *  - `xrayidx`      — which config of the subscription's array to run, over the
 *                     server chosen on the screen; only when present
 *  - `xrayua`       — the User-Agent of the subscription request (panels choose
 *                     the answer's format by it), default [XraySubscription.HAPP_USER_AGENT]
 *  - `xraymtu`      — 576..9000, default 1500
 *  - `xraydns`      — the DNS server (IPv4) the VPN hands the system, default 1.1.1.1
 *  - `xrayv6`       — `1`: an IPv6 address and `::/0` on the TUN; default IPv4
 *                     only, which makes Android block IPv6 for the apps inside
 *                     the VPN: no leak past Xray
 *  - `xrayprobe`    — the https URL fetched through the tunnel to call the
 *                     connect good, default https://www.gstatic.com/generate_204
 *  - `xrayloglevel` — debug, info, warning (default) or error
 *  - `xrayhwid`     — the device id sent as `x-hwid` (1..64 of `[A-Za-z0-9._-]`),
 *                     in place of the device's own, derived from ANDROID_ID
 *                     ([XraySubscription.deviceId], [XrayDeviceId]); see there for why it is sent
 *  - `xrayroute`    — `off`: the panel's Happ routing profile ([XrayRouting]) is
 *                     not used at all: no geo files downloaded or given to
 *                     Xray, no DirectIp routes left out of the tunnel. The
 *                     profile is still read and kept with the subscription.
 *                     `merge`: the profile is merged into the server's config
 *                     ([HappRouting.applyWithFiles]), as every connect did
 *                     before 2026-12-13; the default is Happ's way, the
 *                     server's config as delivered ([VlessRules.RoutingUse.AS_HAPP])
 *  - `xrayfakedns`  — `on`/`off`: Xray's fakedns ([HappRouting.applyFakeDns]) on
 *                     or off whatever the profile's `FakeDNS` says (the panel's
 *                     says false, 2026-12-11); only with `xrayroute=merge`.
 *                     Absent: the profile decides
 *  - `xraysrvdns`   — `system`: the server's own names are resolved with the
 *                     network's DNS alone, as before 2026-12-12; default DoH
 *                     first (Yandex, Google), the network's DNS when DoH gives
 *                     nothing (native `xrayserver`). For A/B benches
 *  - `xraysubfb`    — an https URL asked when the subscription's own address
 *                     gives nothing usable, in place of the panel's
 *                     `fallback-url` header ([SubscriptionFallback]); not kept
 *
 * The URLs, the device id and the body are secrets (the path names the user, the
 * id names the device on the panel, the body holds UUIDs and keys): none is
 * logged, and [toString] hides the URL and the id.
 */
data class XrayOverrides(
    /** `xrayfile`/`xraysub`; null: the API's subscription URL. */
    val source: Source? = null,
    /** `xrayua`; null: [XraySubscription.HAPP_USER_AGENT]. */
    val userAgent: String? = null,
    /** `xrayidx`; null: the server chosen on the screen. */
    val index: Int? = null,
    val mtu: Int = DEFAULT_MTU,
    val dns: String = DEFAULT_DNS,
    val ipv6: Boolean = false,
    val probeUrl: String = DEFAULT_PROBE_URL,
    val logLevel: String = DEFAULT_LOG_LEVEL,
    /** `xrayhwid`; null: the device's own id ([XrayDeviceId]). */
    val hwid: String? = null,
    /** `xrayroute`; false (`off`): the routing profile is not used. */
    val routing: Boolean = true,
    /** `xrayroute=merge`: the routing profile is merged into the server's config, not used as Happ uses it. */
    val mergeProfile: Boolean = false,
    /** `xrayfakedns`; null: the profile's `FakeDNS`. */
    val fakeDns: Boolean? = null,
    /** `xraysrvdns`; false (`system`): the server's names via the network's DNS alone. */
    val serverDoh: Boolean = true,
    /** `xraysubfb`; null: the spare address the panel named, if any. */
    val subscriptionFallback: String? = null,
) {
    // The generated one would print the id; Source.Url hides the URL itself.
    override fun toString() =
        "XrayOverrides(source=$source, userAgent=$userAgent, index=$index, mtu=$mtu, dns=$dns, ipv6=$ipv6, " +
            "probeUrl=$probeUrl, logLevel=$logLevel, hwid=${if (hwid == null) "none" else "<hidden>"}, routing=$routing, merge=$mergeProfile, " +
            "fakeDns=${fakeDns ?: "profile"}, serverDns=${if (serverDoh) "doh" else "system"}, " +
            "subscriptionFallback=${if (subscriptionFallback == null) "none" else "<hidden>"})"

    /** Where the subscription body comes from, in a debug build. */
    sealed interface Source {
        /** A file of that name in the app's files dir. */
        data class AppFile(val name: String) : Source

        /** A provider's URL. */
        data class Url(val url: String) : Source {
            override fun toString() = "Url(<hidden>)"
        }

        /**
         * The keys ask for a source but name no usable one. Still a source, one
         * that fails the connect with [reason]: falling back to the API's URL
         * would leave a test unsure of what it measured.
         */
        data class Invalid(val reason: String) : Source
    }

    /** wgXrayPrepare's options. */
    fun prepareOptions(): String = JSONObject().put("mtu", mtu).put("log_level", logLevel).toString()

    /** wgXrayStart's options; [assetDir] holds geoip.dat/geosite.dat, if any. */
    fun startOptions(assetDir: String): String =
        JSONObject().put("asset_dir", assetDir).put("log_level", logLevel)
            .put("server_dns", if (serverDoh) "doh" else "system").toString()

    companion object {
        const val KEY_SUBSCRIPTION = "xraysub"
        const val KEY_FILE = "xrayfile"
        const val KEY_SUBSCRIPTION_FALLBACK = "xraysubfb"
        const val DEFAULT_MTU = 1500
        const val MIN_MTU = 576
        const val MAX_MTU = 9000
        const val DEFAULT_DNS = "1.1.1.1"
        const val DEFAULT_PROBE_URL = "https://www.gstatic.com/generate_204"
        const val DEFAULT_LOG_LEVEL = "warning"

        /** No overrides: what a release, and a debug build without the keys, runs with. */
        val NONE = XrayOverrides()

        private val KEYS = setOf(
            KEY_SUBSCRIPTION, KEY_FILE, "xrayidx", "xrayua", "xraymtu", "xraydns", "xrayv6",
            "xrayprobe", "xrayloglevel", "xrayhwid", "xrayroute", "xrayfakedns", "xraysrvdns",
            KEY_SUBSCRIPTION_FALLBACK,
        )
        private val LOG_LEVELS = setOf("debug", "info", "warning", "error")
        // A name, not a path: nothing outside the app's files dir.
        private val FILE_NAME = Regex("^[A-Za-z0-9._-]+$")
        // Goes into an HTTP header as is: nothing that could split or bend it.
        private val HWID = Regex("^[A-Za-z0-9._-]{1,64}$")

        /**
         * The bench file's Xray keys, or null when the build is not a debug one
         * (the file is not even opened then), the file is missing, or it has
         * none of them.
         */
        fun load(debug: Boolean, file: File): XrayOverrides? {
            if (!debug) return null
            if (!file.isFile) return null
            return parse(file.readLines())
        }

        fun parse(lines: List<String>): XrayOverrides? {
            val map = lines.mapNotNull { line ->
                val parts = line.split('=', limit = 2)
                if (parts.size != 2) null else parts[0].trim() to parts[1].trim()
            }.toMap()
            if (map.keys.none { it in KEYS }) return null
            val file = map[KEY_FILE]
            val url = map[KEY_SUBSCRIPTION]
            val source = when {
                file == null && url == null -> null
                !file.isNullOrEmpty() ->
                    if (FILE_NAME.matches(file) && file != "." && file != "..") Source.AppFile(file)
                    else Source.Invalid("$KEY_FILE must be a file name inside the app's files directory")
                url != null ->
                    if (isHttpsUrl(url)) Source.Url(url)
                    else Source.Invalid("$KEY_SUBSCRIPTION is not an https URL")
                else -> Source.Invalid("$KEY_FILE is empty")
            }
            return XrayOverrides(
                source = source,
                userAgent = map["xrayua"]?.takeIf { it.isNotEmpty() },
                index = map["xrayidx"]?.toIntOrNull()?.takeIf { it >= 0 },
                mtu = map["xraymtu"]?.toIntOrNull()?.takeIf { it in MIN_MTU..MAX_MTU } ?: DEFAULT_MTU,
                dns = map["xraydns"]?.takeIf { isIpv4(it) } ?: DEFAULT_DNS,
                ipv6 = map["xrayv6"].let { it == "1" || it.equals("true", ignoreCase = true) },
                probeUrl = map["xrayprobe"]?.takeIf { isHttpsUrl(it) } ?: DEFAULT_PROBE_URL,
                logLevel = map["xrayloglevel"]?.lowercase()?.takeIf { it in LOG_LEVELS } ?: DEFAULT_LOG_LEVEL,
                hwid = map["xrayhwid"]?.takeIf { HWID.matches(it) },
                routing = !map["xrayroute"].equals("off", ignoreCase = true),
                mergeProfile = map["xrayroute"].equals("merge", ignoreCase = true),
                fakeDns = when (map["xrayfakedns"]?.lowercase()) {
                    "on", "1", "true" -> true
                    "off", "0", "false" -> false
                    else -> null
                },
                serverDoh = !map["xraysrvdns"].equals("system", ignoreCase = true),
                subscriptionFallback = map[KEY_SUBSCRIPTION_FALLBACK]?.takeIf { isHttpsUrl(it) },
            )
        }

        fun isHttpsUrl(value: String): Boolean = try {
            val uri = URI(value)
            uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrEmpty()
        } catch (_: Exception) {
            false
        }

        /** A dotted-quad IPv4 literal; VpnService.Builder takes nothing looser. */
        internal fun isIpv4(value: String): Boolean {
            val parts = value.split('.')
            return parts.size == 4 && parts.all { p ->
                p.length in 1..3 && p.all { it in '0'..'9' } && p.toInt() <= 255
            }
        }
    }
}
