/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import org.junit.Assert.assertEquals
import org.junit.Test

class DirectRoutesTest {
    private fun routes(vararg directIp: String, ipv6: Boolean = false, dns: String = "1.1.1.1") =
        DirectRoutes.of(directIp.toList(), ipv6, dns)

    @Test
    fun `bare IPv4 addresses become host routes, as Happ takes them`() {
        val r = routes("77.88.8.8", " 5.255.255.5 ", "010.0.0.1")
        assertEquals(listOf("77.88.8.8/32", "5.255.255.5/32", "10.0.0.1/32"), r.routes)
        assertEquals(0, r.skipped)
    }

    @Test
    fun `CIDRs, codes and names stay in the tunnel`() {
        val r = routes("10.0.0.0/8", "geoip:private", "geoip:ru", "ext:geoip.dat:ru", "yandex.ru", "256.1.1.1", "1.2.3", "")
        assertEquals(emptyList<String>(), r.routes)
        assertEquals(8, r.skipped)
    }

    @Test
    fun `the TUN's own network, the VPN's DNS server and the any address are never left out`() {
        val r = routes("172.19.0.1", "172.19.0.3", "172.19.0.4", "1.1.1.1", "0.0.0.0", "8.8.8.8", dns = "1.1.1.1")
        assertEquals(listOf("172.19.0.4/32", "8.8.8.8/32"), r.routes)
        assertEquals(4, r.skipped)
        // Another DNS server: 1.1.1.1 is then an address like any other.
        assertEquals(listOf("1.1.1.1/32"), routes("1.1.1.1", dns = "77.88.8.8").routes)
    }

    @Test
    fun `IPv6 only on a TUN that routes it`() {
        assertEquals(emptyList<String>(), routes("2a02:6b8::feed:0ff").routes)
        val r = routes("2a02:6b8::feed:0ff", "[2001:db8::1]", "::", "fdfe:dcba:9876::2", "2001:db8::/32", ipv6 = true)
        assertEquals(listOf("2a02:6b8:0:0:0:0:feed:ff/128", "2001:db8:0:0:0:0:0:1/128"), r.routes)
        assertEquals(3, r.skipped)
    }

    @Test
    fun `duplicates count as skipped and the cap holds`() {
        val r = routes("8.8.8.8", "008.8.8.8", "8.8.8.8")
        assertEquals(listOf("8.8.8.8/32"), r.routes)
        assertEquals(2, r.skipped)
        val many = (0 until DirectRoutes.MAX + 10).map { "10.0.${it / 256}.${it % 256}" }
        val capped = DirectRoutes.of(many, ipv6 = false, dnsServer = "1.1.1.1")
        assertEquals(DirectRoutes.MAX, capped.routes.size)
        assertEquals(10, capped.skipped)
    }
}
