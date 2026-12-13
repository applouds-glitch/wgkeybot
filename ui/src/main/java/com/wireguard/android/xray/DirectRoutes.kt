/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.backend.XrayLaunch
import java.net.Inet6Address
import java.net.InetAddress

/**
 * The routing profile's DirectIp addresses that a VLESS tunnel leaves out
 * (GoBackend.excludeRoutes, Android 13+), as the Happ client does for a server
 * it runs as delivered (2026-12-13, the user: "Да, как в Happ";
 * [VlessRules.RoutingUse.AS_HAPP]). Pure, so the JVM tests pin it.
 *
 * Happ (decompiled APK, su/happ/proxyutility/service/HappVpnService.java
 * 598-614): it keeps the entries defpackage/xa9.z() accepts — a bare IPv4
 * address (a full-match dotted-quad regex that allows leading zeros,
 * xa9.java:897) or a bare IPv6 address (xa9.w(), brackets stripped,
 * xa9.java:854-863) — and excludes each as a /32 or /128 (l90.t(); its CIDR
 * branch is never reached, xa9.z() refuses a "/"). CIDRs, `geoip:`/`ext:`
 * codes and anything else stay in the tunnel. So here, with these changes:
 *  - IPv6 only when the TUN routes IPv6 ([of]'s `ipv6`): without, Android
 *    blocks IPv6 for the apps inside the VPN, and a hole for one address
 *    would let it out past the block;
 *  - 0.0.0.0 and :: are skipped (no host);
 *  - never the TUN's own networks ([XrayLaunch.TUN_ADDRESS_V4],
 *    [XrayLaunch.TUN_ADDRESS_V6]) nor the DNS server the VPN hands the system:
 *    a profile listing 1.1.1.1 would otherwise send every app's DNS past the
 *    VPN, where an operator's whitelist may drop it;
 *  - duplicates dropped, the profile's order kept, at most [MAX].
 *
 * The addresses are the provider's data: callers log [Result.routes]' size
 * and [Result.skipped], never an entry.
 */
object DirectRoutes {
    /** Most routes left out (a profile's lists are long only in codes). */
    const val MAX = 256

    /** [routes]: `a.b.c.d/32` or `x::y/128`; [skipped]: every other entry. */
    class Result(val routes: List<String>, val skipped: Int)

    // xa9.z()'s IPv4 pattern, as Happ has it: each octet 0-255 with up to two leading zeros.
    private val IPV4 = Regex(
        "^([01]?[0-9]?[0-9]|2[0-4][0-9]|25[0-5])\\.([01]?[0-9]?[0-9]|2[0-4][0-9]|25[0-5])\\." +
            "([01]?[0-9]?[0-9]|2[0-4][0-9]|25[0-5])\\.([01]?[0-9]?[0-9]|2[0-4][0-9]|25[0-5])$",
    )

    // xa9.w()'s IPv6 pattern: a "::" form, or eight full groups.
    private val IPV6 = Regex(
        "^((?:[0-9A-Fa-f]{1,4}))?((?::[0-9A-Fa-f]{1,4}))*::((?:[0-9A-Fa-f]{1,4}))?((?::[0-9A-Fa-f]{1,4}))*" +
            "|((?:[0-9A-Fa-f]{1,4}))((?::[0-9A-Fa-f]{1,4})){7}$",
    )

    /**
     * The routes for [directIp] (the profile's DirectIp, as kept), on a TUN
     * that routes IPv6 or not ([ipv6]), whose DNS server is [dnsServer].
     */
    fun of(directIp: List<String>, ipv6: Boolean, dnsServer: String): Result {
        val inside = buildList {
            add(prefix(XrayLaunch.TUN_ADDRESS_V4, XrayLaunch.TUN_PREFIX_V4))
            add(prefix(XrayLaunch.TUN_ADDRESS_V6, XrayLaunch.TUN_PREFIX_V6))
            v4(dnsServer)?.let { add(it to 32) }
        }
        val routes = LinkedHashSet<String>()
        var skipped = 0
        for (raw in directIp) {
            val entry = raw.trim()
            val address = v4(entry) ?: if (ipv6) v6(entry) else null
            if (address == null || address.all { it == 0.toByte() } || inside.any { (net, len) -> within(address, net, len) } ||
                routes.size >= MAX
            ) {
                skipped++
                continue
            }
            val route = if (address.size == 4) address.joinToString(".") { (it.toInt() and 0xff).toString() } + "/32"
            else (InetAddress.getByAddress(address) as Inet6Address).hostAddress!!.substringBefore('%') + "/128"
            if (!routes.add(route)) skipped++
        }
        return Result(routes.toList(), skipped)
    }

    /** The bytes of a bare IPv4 address Happ takes ("010.0.0.1" is 10.0.0.1, as Java reads it), or null. */
    private fun v4(s: String): ByteArray? {
        val m = IPV4.matchEntire(s) ?: return null
        return ByteArray(4) { m.groupValues[it + 1].toInt().toByte() }
    }

    /** The bytes of a bare IPv6 address Happ takes, brackets allowed, or null. */
    private fun v6(s: String): ByteArray? {
        val bare = if (s.startsWith("[") && s.endsWith("]")) s.substring(1, s.length - 1) else s
        if (!IPV6.matches(bare)) return null
        // The pattern admits only hex groups and colons: a literal, never a name to look up.
        return try {
            InetAddress.getByName(bare).address.takeIf { it.size == 16 }
        } catch (_: Exception) {
            null
        }
    }

    private fun prefix(address: String, length: Int): Pair<ByteArray, Int> =
        (v4(address) ?: v6(address)!!) to length

    /** Whether [address] is inside [net]/[length] (same family only). */
    private fun within(address: ByteArray, net: ByteArray, length: Int): Boolean {
        if (address.size != net.size) return false
        for (bit in 0 until length) {
            val i = bit / 8
            val mask = 0x80 ushr (bit % 8)
            if ((address[i].toInt() and mask) != (net[i].toInt() and mask)) return false
        }
        return true
    }
}
