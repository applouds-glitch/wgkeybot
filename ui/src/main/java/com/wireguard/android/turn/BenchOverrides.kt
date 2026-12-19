/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.turn

/**
 * Debug-build overrides for one proxy start, read from `files/ab.txt`.
 *
 * WHY. The phone's A/B benches (info/bench, 2026-10-21 onwards) compare relay
 * layouts and stream counts, and the app has no tunnel editor to set them: the
 * bot reissues the config, and TunnelDetailFragment is unreachable. Every bench
 * so far patched [TurnProxyManager] by hand and reverted it after; from
 * 2026-11-07 the bench copy (`.abtest`) is the only build this Mac can install
 * beside the user's app, so the hook stays, in debug builds only — a release
 * never reads the file. Written over adb with `run-as <pkg> sh -c 'cat >
 * files/ab.txt'`, deleted the same way; a missing file changes nothing.
 *
 * Lines are `key=value`; unknown keys and malformed lines are ignored, a key
 * absent keeps the config's value:
 *  - `extra`   — ExtraRelays, as the config line holds them (`IP[:port], …`)
 *  - `turnip`  — TurnIP pin
 *  - `streams` — stream count for this start
 *  - `spc`     — StreamsPerCred
 *  - `peer`    — the proxy server (`host:port`) for this start: a second server
 *                build on a spare port of the same host, beside production
 *                (2026-11-12: a test build of the server ran on a spare port
 *                while the production port kept serving users)
 *  - `api`     — the ways to our API (util.ApiRoute), for the app's requests
 *                (config import and refresh) and native's credential fetch
 *                alike: `mirror` skips the API's own address, so the mirror
 *                is asked first; `dnstun` skips both direct ways, straight to
 *                the DNS tunnel. Read by util.ApiClient and native
 *                (api_override_debug.go), not here
 *  - `icon`    — the launcher icon whatever the date: `newyear` or `standard`.
 *                Read by util.LauncherIcon, not here
 *  - `netcheck` — what the check after a failed connect finds, with nothing
 *                asked: `signin` or `date`. Read by util.NetworkCheck, not here
 *  - `xraysub`, `xrayfile`, `xrayidx`, `xrayua`, `xraymtu`, `xraydns`, `xrayv6`,
 *    `xrayprobe`, `xrayloglevel`, `xrayhwid`, `xrayroute`, `xrayfakedns` — VLESS (Xray-core,
 *                2026-12-11): `xraysub` (a Happ-style JSON subscription URL) or
 *                `xrayfile` (its body in a file of the app's files dir) stand in
 *                for the API's subscription and make VLESS available; VLESS
 *                itself is chosen on the main screen. The rest tune it (`xrayidx`:
 *                the server, over the one chosen; `xrayhwid`: the device id sent
 *                to the panel; `xrayroute=off`: the panel's Happ routing profile
 *                is not applied, the server's config runs as the panel wrote it;
 *                `xrayfakedns=on|off`: Xray's fakedns whatever the profile says).
 *                Read by xray.XrayOverrides, not here
 */
data class BenchOverrides(
    val extraRelays: String? = null,
    val turnIp: String? = null,
    val streams: Int? = null,
    val streamsPerCred: Int? = null,
    val peer: String? = null,
) {
    val isEmpty: Boolean
        get() = extraRelays == null && turnIp == null && streams == null && streamsPerCred == null && peer == null

    companion object {
        const val FILE_NAME = "ab.txt"
        private val PEER = Regex("^[^\\s:]+:\\d{1,5}$")

        fun parse(lines: List<String>): BenchOverrides {
            val map = lines.mapNotNull { line ->
                val parts = line.split('=', limit = 2)
                if (parts.size != 2) null else parts[0].trim() to parts[1].trim()
            }.toMap()
            return BenchOverrides(
                extraRelays = map["extra"],
                turnIp = map["turnip"],
                streams = map["streams"]?.toIntOrNull()?.takeIf { it in 1..128 },
                streamsPerCred = map["spc"]?.toIntOrNull()?.takeIf { it in 1..TurnSettings.MAX_STREAMS_PER_CREDENTIAL },
                // host:port with a port; anything else would only fail the start.
                peer = map["peer"]?.takeIf { PEER.matches(it) },
            )
        }
    }
}
