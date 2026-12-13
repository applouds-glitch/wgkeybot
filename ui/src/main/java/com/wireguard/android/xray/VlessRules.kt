/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

/**
 * The decisions around the VLESS choice, pure so the JVM tests can pin them;
 * [ProtocolChoice] feeds them from storage.
 */
object VlessRules {
    /** How the app connects: its usual way, or VLESS. */
    enum class Protocol(val pref: String) {
        /**
         * WireGuard through VK's relays (TURN): the way that works under the mobile
         * operators' whitelists. "Белые списки" on screen. What runs without a
         * subscription.
         */
        WHITELISTS("whitelists"),

        /** An ordinary VPN: VLESS through Xray-core to a server of the subscription. */
        VLESS("vless");

        companion object {
            fun fromPref(value: String?): Protocol? = entries.firstOrNull { it.pref == value }
        }
    }

    /**
     * Whether VLESS is offered at all: a subscription URL is known — our API's
     * (`subscription_url`), or in a debug build a source from `files/ab.txt`
     * ([XrayOverrides.Source], an unusable one included, so that a bench sees
     * its typo fail instead of the choice vanishing). Without one the app looks
     * and connects exactly as before VLESS.
     */
    fun available(apiUrl: String?, debugSource: XrayOverrides.Source?): Boolean =
        !apiUrl.isNullOrEmpty() || debugSource != null

    /**
     * The choice: the one stored, as it is; with none, VLESS (2026-12-12, the
     * user's call: "при первом запуске чтобы по умолчанию был vless"). The
     * default is not written anywhere, so it stays a default: without a
     * subscription [inEffect] still runs Whitelists, and once one arrives the
     * same unset choice is VLESS by itself.
     *
     * For an update this means: the released app has no VLESS, so nobody has a
     * stored choice, and after the update everyone whose config answer carries
     * a subscription URL connects with VLESS — the tile, the widget and a
     * restore included — until they switch to Whitelists on the main screen.
     *
     * A TV too (2026-12-12, the user: "добавь VLESS на тв"): its layout has
     * the switch and the server row since then, so the default no longer
     * leaves it without a way back to Whitelists.
     */
    fun chosenOrDefault(stored: Protocol?): Protocol = stored ?: Protocol.VLESS

    /** What the next connect uses: VLESS only while it is [available]. */
    fun inEffect(chosen: Protocol, available: Boolean): Protocol =
        if (chosen == Protocol.VLESS && available) Protocol.VLESS else Protocol.WHITELISTS

    /**
     * What the screens show (the switch, the status card's label, whether
     * sharing is offered): the protocol of the tunnel that is up ([running]),
     * else the next connect's ([inEffect]). The choice cannot change under a
     * tunnel, but what it means can: with the default unset, a subscription
     * URL that a config refresh brings while WireGuard runs turns the next
     * connect into VLESS, and the screen would have named VLESS for the
     * WireGuard tunnel and hidden its sharing (2026-12-12).
     */
    fun shown(inEffect: Protocol, running: Protocol?): Protocol = running ?: inEffect

    /**
     * Whether the VLESS choices (the protocol, the server) are refused now with "disconnect first": while a tunnel is up
     * ([tunnelUp]), a connect is on its way here ([connecting]: the main
     * screen's own, before the tracker hears of it), or the screens show
     * anything but Disconnected or Failed (not [screenIdle]: a connect from
     * the tile or the widget, a teardown). The choices are read when a connect
     * starts, and a change under a running tunnel would leave the screens
     * naming what is not running.
     */
    fun choiceLocked(tunnelUp: Boolean, connecting: Boolean, screenIdle: Boolean): Boolean =
        tunnelUp || connecting || !screenIdle

    /** What picking a VLESS server on the main screen does now ([serverChange]). */
    enum class ServerChange {
        /** Nothing is up: kept for the next connect. */
        STORE,

        /** A VLESS session is up and settled: the new server runs in it at once, the VPN stays up. */
        LIVE,

        /** Not now ("disconnect first"): a connect, a switch or a teardown is under way, or WireGuard is up. */
        LOCKED,
    }

    /**
     * Picking a server (2026-12-13, the user: "vless можно сменить сервер без
     * отключения, это же дешево"): while a VLESS session is up, the new server
     * starts in it ([ServerChange.LIVE], TunnelManager.switchXrayServer)
     * instead of "disconnect first". Only a settled session — [vlessProven]:
     * its probe passed, and false again while a switch runs — and with no
     * connect on its way ([connecting]), whatever the screen shows besides: a
     * server that stopped answering is exactly when another one is wanted.
     * With nothing up, the choice is kept as before ([choiceLocked]); under a
     * WireGuard tunnel the server row is not even on screen.
     */
    fun serverChange(running: Protocol?, vlessProven: Boolean, connecting: Boolean, screenIdle: Boolean): ServerChange =
        when {
            connecting -> ServerChange.LOCKED
            running == Protocol.VLESS -> if (vlessProven) ServerChange.LIVE else ServerChange.LOCKED
            running == null && screenIdle -> ServerChange.STORE
            else -> ServerChange.LOCKED
        }

    /**
     * What a VLESS connect does with the panel's Happ routing profile
     * ([routingUse]). Since 2026-12-13 (the user: "Да, как в Happ") it is used
     * as the Happ client uses it for a subscription of full Xray configs: the
     * server's config runs as the panel delivered it, and the profile only
     * brings the geo files and its DirectIp addresses left out of the tunnel.
     * No choice in Settings (2026-12-13, the user: "убери выбор маршрутизации в
     * настройках для vless"; it was "everything through the VPN" vs the
     * profile from 2026-12-12, and by then they differed by those addresses
     * alone). A stored `vless_routing` is no longer read.
     */
    enum class RoutingUse {
        /**
         * As the Happ client (2026-12-13, the default): the server's config as
         * delivered — no rule, DNS server or FakeDNS of the profile in it — the
         * geo files as Xray's asset directory, the profile's DirectIp
         * addresses out of the tunnel (DirectRoutes, Android 13+).
         */
        AS_HAPP,

        /**
         * Debug `xrayroute=merge`: merged into the server's config
         * (HappRouting.applyWithFiles, with the files there are), as every
         * connect did before 2026-12-13; Xray may refuse it ([REFUSED]).
         */
        MERGE,

        /** Debug `xrayroute=off`: not used at all. */
        OFF_DEBUG,

        /** Merged only: Xray refused it before (XrayRouting.isRefused); not merged until the panel changes it. */
        REFUSED,
    }

    /**
     * The routing profile at a connect: the debug `xrayroute=off`
     * ([debugRouting] false) wins over everything, then the debug
     * `xrayroute=merge` ([merge]) and, merged
     * only, a profile Xray [refused] before. A profile used as Happ does is
     * never refused: nothing of it goes into the config Xray loads.
     */
    fun routingUse(debugRouting: Boolean, merge: Boolean, refused: Boolean): RoutingUse = when {
        !debugRouting -> RoutingUse.OFF_DEBUG
        !merge -> RoutingUse.AS_HAPP
        refused -> RoutingUse.REFUSED
        else -> RoutingUse.MERGE
    }

    /**
     * Whether the profile's geo files are kept up to date (after a fresh
     * fetch) and waited for at a connect: always but with `xrayroute=off`.
     * The server's config runs as delivered, and its own `geosite:`/`geoip:`
     * rules read the files the profile brings.
     */
    fun routingWanted(debugRouting: Boolean): Boolean = debugRouting

    /**
     * Which server of the subscription runs, by index into its [remarks]:
     *  - [debugIndex] (`xrayidx`) when the key is there, as it is — out of range
     *    fails the connect rather than running another server unasked;
     *  - else the first one named [storedName]: the choice is kept by name, not
     *    index, because the panel may reorder its list;
     *  - else, and for a name that is gone, the first server.
     */
    fun pickServer(remarks: List<String>, storedName: String?, debugIndex: Int?): Int {
        if (debugIndex != null) return debugIndex
        if (storedName != null) {
            val found = remarks.indexOf(storedName)
            if (found >= 0) return found
        }
        return 0
    }
}
