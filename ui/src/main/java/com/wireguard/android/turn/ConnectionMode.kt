/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context
import com.wireguard.android.Application

/**
 * The transport choice. Chosen on the settings screen only, on the phone and
 * on the TV alike: the TV footer had a row of its own for it until the TV got
 * its settings screen, and two ways in to one preference were one too many.
 *
 * Three modes:
 * - [Mode.STANDARD]: the config as it is, through VK's relays.
 * - [Mode.COMPATIBLE]: proxy_v2 without WRAP, one link, through the same relays
 *   (TurnProxyManager). Called "reserve" until 2026-12-05, when the name went to
 *   the DNS tunnel; a stored "reserve" is read as this one.
 * - [Mode.DNS], "Резервный" on screen: WireGuard through the DNS tunnel to our
 *   gate and on to the config's TURN proxy server (dnstun_transport.go), with
 *   no VK in the way — for a network that lets nothing through but DNS. Speed
 *   enough to stay in touch, no more.
 *
 * The connect path reads the choice through [inEffect]: it had literals of its
 * own for the keys once, and nothing but a comment kept them in step.
 *
 * Not every mode is there for every config: see [isOffered].
 */
object ConnectionMode {
    enum class Mode(val pref: String) {
        STANDARD("standard"),
        COMPATIBLE("compatible"),
        DNS("dns");

        companion object {
            fun fromPref(value: String?): Mode? = entries.firstOrNull { it.pref == value }
        }
    }

    private const val PREFS = "turn_mode"
    private const val KEY = "connection_mode"
    /** The two-way switch before the DNS mode: true was the compatible mode. */
    private const val LEGACY_KEY = "stability_mode"

    /** The mode chosen, whether or not it is offered for the config in use. */
    fun mode(context: Context): Mode {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        Mode.fromPref(prefs.getString(KEY, null))?.let { return it }
        return if (prefs.getBoolean(LEGACY_KEY, false)) Mode.COMPATIBLE else Mode.STANDARD
    }

    fun setMode(context: Context, mode: Mode) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY, mode.pref)
            .remove(LEGACY_KEY)
            .apply()
    }

    /**
     * Whether a config with these TURN settings has [mode] at all; an unknown
     * config (null: before the tunnels load, or without one) has every mode.
     *
     * - The compatible mode is proxy_v2 without WRAP put in place of the
     *   config's peer type, and a server set up for SRTP listens for SRTP and
     *   nothing else (`-peer-type srtp` in vk-turn-proxy): for such a config
     *   it cannot connect.
     * - The DNS mode speaks to the config's TURN proxy server as a relay does
     *   for peer type "wireguard": the WRAP'd session header, then WireGuard.
     *   It needs that server (#@wgt:IPPort) and its WRAP key, and a server that
     *   takes WRAP (peer type wireguard, or both).
     */
    fun isOffered(mode: Mode, settings: TurnSettings?): Boolean {
        if (settings == null) return true
        return when (mode) {
            Mode.STANDARD -> true
            Mode.COMPATIBLE -> settings.peerType != "srtp"
            Mode.DNS -> settings.peerType == "wireguard" && settings.wrapKey.isNotBlank() && settings.peer.isNotBlank()
        }
    }

    /** [isOffered] for the config of the tunnel the choice applies to. */
    fun isOffered(mode: Mode): Boolean = isOffered(mode, primarySettings())

    /**
     * The mode the next connect with these settings uses: the one chosen if
     * the config has it, the standard one otherwise — a mode stored while
     * another config was in use does not count.
     */
    fun inEffect(context: Context, settings: TurnSettings?): Mode =
        mode(context).takeIf { isOffered(it, settings) } ?: Mode.STANDARD

    fun inEffect(context: Context): Mode = inEffect(context, primarySettings())

    private fun primarySettings(): TurnSettings? =
        Application.getTunnelManager().primaryTunnelOrNull()?.turnSettings
}
