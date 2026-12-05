/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.util

import org.json.JSONObject

/**
 * The ways to our API and their order, for [ApiClient]; native's credential
 * fetch keeps the same rules and the same file (api_route.go).
 *
 * WHY. The API has a second address, the mirror: the same server behind Yandex
 * Cloud CDN (the bot's TURN-DEPLOY.md, in service since 2026-12-05), whose edges
 * a whitelist that drops the API's own address may let through. Its host name
 * is not in the app's source: the native library keeps it masked beside the
 * built-in DNS tunnel (dnstun/builtin.go) and hands it over through
 * TurnBackend.wgApiMirrorHost, and nothing the app logs or shows names it
 * ([redactedHost]). So a request
 * goes to the API's address, then to the mirror, then through the DNS tunnel
 * ([DnsTunnelFallback]). Only no answer at all moves on: an answer from either
 * address (401, 426, any status) is the server's word, and the other would say
 * the same.
 *
 * When the API's own address gets no answer over the physical network the phone
 * remembers it ([FILE_NAME], shared with native) and puts the mirror first for
 * [MIRROR_FIRST_MS]: a whitelist that drops the address once drops it on the
 * next request too, and each such request would wait the direct timeout for
 * nothing first (the user's call, 2026-12-05). The mark lapses on its own, and
 * the API's address is then asked first again once; an answer from it, whatever
 * it says, lifts the mark at once.
 */
object ApiRoute {
    const val PRIMARY_BASE = "https://key.shadowgate.online"

    /** What the mirror's host name becomes in a message or a log line. */
    const val MIRROR_STAND_IN = "<mirror>"

    /** In the app's files directory, beside native's other state; native reads and writes it too. */
    const val FILE_NAME = "api_route.json"
    private const val FILE_VERSION = 1

    /**
     * How long one failure of the API's own address puts the mirror first
     * (apiMirrorFirstFor in native). A day: a phone that left the whitelisted
     * network pays one more direct wait a day, not one per request.
     */
    const val MIRROR_FIRST_MS = 24 * 60 * 60 * 1000L

    enum class Way { PRIMARY, MIRROR, DNS_TUNNEL }

    /** `api=` in a debug build's `files/ab.txt` (turn.BenchOverrides). */
    enum class Override { MIRROR, DNSTUN }

    /**
     * The order to ask the API in. The DNS tunnel is always last; [ApiClient]
     * asks whether our tunnel is up again before it, and skips it then.
     * [Override.MIRROR] takes the API's address out; [Override.DNSTUN] both
     * direct ways, but only while our tunnel is down: the DNS tunnel is never
     * asked with it up, and the request would have no way at all. Without a
     * mirror ([hasMirror] false: a library without one built in) its way drops
     * out.
     */
    fun ways(mirrorFirst: Boolean, override: Override?, ourTunnelUp: Boolean, hasMirror: Boolean = true): List<Way> {
        val direct = when {
            override == Override.DNSTUN && !ourTunnelUp -> emptyList()
            override == Override.MIRROR -> listOf(Way.MIRROR)
            mirrorFirst -> listOf(Way.MIRROR, Way.PRIMARY)
            else -> listOf(Way.PRIMARY, Way.MIRROR)
        }
        return direct.filter { hasMirror || it != Way.MIRROR } + Way.DNS_TUNNEL
    }

    /**
     * The URL of [path] for [way], the mirror's at [mirrorHost]. The DNS tunnel
     * asks the API's own address: its exit reaches it.
     */
    fun url(way: Way, path: String, mirrorHost: String?): String =
        if (way == Way.MIRROR) "https://${requireNotNull(mirrorHost)}$path" else PRIMARY_BASE + path

    /** [text] with [host] — any case — put as [MIRROR_STAND_IN]. */
    fun redactedHost(text: String?, host: String): String? =
        text?.replace(host, MIRROR_STAND_IN, ignoreCase = true)

    /** Whether a mark made at [markedAtMs] puts the mirror first at [nowMs]; a mark from the future does not. */
    fun mirrorFirst(markedAtMs: Long?, nowMs: Long): Boolean =
        markedAtMs != null && markedAtMs > 0 && nowMs - markedAtMs in 0 until MIRROR_FIRST_MS

    /** The mark's time out of the file's text; null for anything this build cannot read. */
    fun parseMark(json: String?): Long? = runCatching {
        val obj = JSONObject(json ?: return null)
        if (obj.optInt("v") != FILE_VERSION) return null
        obj.optLong("primary_failed_ms").takeIf { it > 0 }
    }.getOrNull()

    fun markJson(markedAtMs: Long): String =
        JSONObject().put("v", FILE_VERSION).put("primary_failed_ms", markedAtMs).toString()

    fun override(lines: List<String>): Override? = lines.firstNotNullOfOrNull { line ->
        val parts = line.split('=', limit = 2)
        if (parts.size != 2 || parts[0].trim() != "api") null
        else when (parts[1].trim()) {
            "mirror" -> Override.MIRROR
            "dnstun" -> Override.DNSTUN
            else -> null
        }
    }
}
