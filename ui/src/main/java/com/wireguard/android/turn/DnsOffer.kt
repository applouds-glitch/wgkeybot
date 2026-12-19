/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.turn

import android.content.Context

/**
 * When the main screen offers the DNS mode ([ConnectionMode.Mode.DNS]) after a
 * connect that failed: when VK's relays answered neither over UDP nor over TCP
 * on this network, or VK itself does not answer on it — what the DNS mode is
 * for, a network that lets nothing through but DNS (the user's wish of
 * 2026-12-05).
 *
 * One connect tries one transport ([RelayTransport]: the choice cannot be "try
 * UDP, fall back", since a failed attempt can cost minutes of blocked DNS on
 * the network that needs TCP), so the two failures come from two connects —
 * one in Auto or UDP, the other with TCP — and are remembered between them:
 * per transport, with the network they happened on and when. A failure on
 * another network, or older than [WINDOW_MS], says nothing about this one; a
 * connect that gets through clears its transport's.
 *
 * Pure, so that JVM tests pin it; the store is the thin Android part below.
 */
object DnsOffer {
    /** How long a failure counts toward the offer. */
    const val WINDOW_MS = 30 * 60_000L

    data class Failure(val atMs: Long, val network: Long)

    data class Failures(val udp: Failure? = null, val tcp: Failure? = null) {
        fun with(overTcp: Boolean, failure: Failure?): Failures =
            if (overTcp) copy(tcp = failure) else copy(udp = failure)
    }

    enum class Reason {
        /** VK never answered over this network (TurnVkUnreachable). */
        VK_UNREACHABLE,

        /** The relays got no handshake through, over UDP and over TCP alike. */
        RELAYS_UNANSWERED,
    }

    /** Both transports failed on [network] within the window before [nowMs]. */
    fun bothTransportsFailed(failures: Failures, network: Long, nowMs: Long): Boolean {
        fun counts(f: Failure?) = f != null && network != 0L && f.network == network && nowMs - f.atMs in 0..WINDOW_MS
        return counts(failures.udp) && counts(failures.tcp)
    }

    /**
     * Whether a connect that failed for [reason] offers the DNS mode: only
     * when the config has that mode and it is not the one that failed.
     */
    fun shouldOffer(
        reason: Reason?,
        failures: Failures,
        network: Long,
        nowMs: Long,
        dnsOffered: Boolean,
        modeInEffect: ConnectionMode.Mode,
    ): Boolean {
        if (!dnsOffered || modeInEffect == ConnectionMode.Mode.DNS) return false
        return when (reason) {
            Reason.VK_UNREACHABLE -> true
            Reason.RELAYS_UNANSWERED -> bothTransportsFailed(failures, network, nowMs)
            null -> false
        }
    }

    // ── Android ────────────────────────────────────────────────────────────────

    private const val PREFS = "turn_mode"
    private const val UDP_AT = "dns_offer_udp_failed_at"
    private const val UDP_NET = "dns_offer_udp_failed_net"
    private const val TCP_AT = "dns_offer_tcp_failed_at"
    private const val TCP_NET = "dns_offer_tcp_failed_net"

    fun failures(context: Context): Failures {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        fun read(at: String, net: String) = p.getLong(at, 0L).takeIf { it > 0 }?.let { Failure(it, p.getLong(net, 0L)) }
        return Failures(udp = read(UDP_AT, UDP_NET), tcp = read(TCP_AT, TCP_NET))
    }

    /** A TURN connect over this transport got no handshake through on [network]. */
    fun noteFailure(context: Context, overTcp: Boolean, network: Long, nowMs: Long = System.currentTimeMillis()) {
        val (at, net) = if (overTcp) TCP_AT to TCP_NET else UDP_AT to UDP_NET
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putLong(at, nowMs).putLong(net, network).apply()
    }

    /**
     * The connects that failed did so for a reason the relays have no part in
     * (a Wi-Fi sign-in page, a wrong date: [com.wireguard.android.util.NetworkCheck]).
     */
    fun forgetFailures(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .remove(UDP_AT).remove(UDP_NET).remove(TCP_AT).remove(TCP_NET).apply()
    }

    /** A TURN connect over this transport got through: its failure is history. */
    fun noteSuccess(context: Context, overTcp: Boolean) {
        val (at, net) = if (overTcp) TCP_AT to TCP_NET else UDP_AT to UDP_NET
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(at).remove(net).apply()
    }
}

/**
 * A TURN connect that got no WireGuard handshake through the relays. The
 * message is the user-facing text; [overTcp] is the transport it tried.
 */
open class RelaysUnanswered(message: String, val overTcp: Boolean) : Exception(message)

/**
 * A TURN connect whose relays answered while the server behind them did not
 * ([TurnProxyManager.START_SERVER_SILENT]): berlin and berlin2 from 2026-12-04,
 * cut off from Russian networks. Booked for the DNS mode's offer like any
 * connect the relays did not carry, and the main screen fetches the config
 * ahead of its schedule on it ([com.wireguard.android.util.SilentServerRefresh]):
 * the bot may have moved the user to another server.
 */
class ServerSilent(message: String, overTcp: Boolean) : RelaysUnanswered(message, overTcp)
