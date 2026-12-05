/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.turn

import com.wireguard.android.turn.ConnectionMode.Mode
import com.wireguard.android.turn.DnsOffer.Failure
import com.wireguard.android.turn.DnsOffer.Failures
import com.wireguard.android.turn.DnsOffer.Reason
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DnsOfferTest {
    private val net = 101L
    private val now = 10_000_000L

    private fun offer(
        reason: Reason?,
        failures: Failures,
        network: Long = net,
        dnsOffered: Boolean = true,
        mode: Mode = Mode.STANDARD,
    ) = DnsOffer.shouldOffer(reason, failures, network, now, dnsOffered, mode)

    @Test
    fun `one transport failing is not enough`() {
        val udpOnly = Failures(udp = Failure(now - 1_000, net))
        assertFalse(offer(Reason.RELAYS_UNANSWERED, udpOnly))
        val tcpOnly = Failures(tcp = Failure(now - 1_000, net))
        assertFalse(offer(Reason.RELAYS_UNANSWERED, tcpOnly))
    }

    @Test
    fun `UDP and TCP both failing on this network offers it`() {
        val both = Failures(udp = Failure(now - 20 * 60_000, net), tcp = Failure(now - 1_000, net))
        assertTrue(offer(Reason.RELAYS_UNANSWERED, both))
        // In either order, and with the compatible mode chosen.
        assertTrue(offer(Reason.RELAYS_UNANSWERED, Failures(udp = both.tcp, tcp = both.udp), mode = Mode.COMPATIBLE))
    }

    @Test
    fun `a failure on another network or long ago does not count`() {
        val otherNet = Failures(udp = Failure(now - 1_000, 202), tcp = Failure(now - 1_000, net))
        assertFalse(offer(Reason.RELAYS_UNANSWERED, otherNet))
        val old = Failures(udp = Failure(now - DnsOffer.WINDOW_MS - 1, net), tcp = Failure(now - 1_000, net))
        assertFalse(offer(Reason.RELAYS_UNANSWERED, old))
        // No network known now: nothing to match them against.
        val both = Failures(udp = Failure(now - 1_000, 0), tcp = Failure(now - 1_000, 0))
        assertFalse(offer(Reason.RELAYS_UNANSWERED, both, network = 0))
    }

    @Test
    fun `VK not answering at all offers it at once`() {
        assertTrue(offer(Reason.VK_UNREACHABLE, Failures()))
    }

    @Test
    fun `not for a config without the DNS mode, nor when it is the mode that failed`() {
        val both = Failures(udp = Failure(now - 1_000, net), tcp = Failure(now - 1_000, net))
        assertFalse(offer(Reason.RELAYS_UNANSWERED, both, dnsOffered = false))
        assertFalse(offer(Reason.VK_UNREACHABLE, both, mode = Mode.DNS))
        assertFalse(offer(null, both))
    }

    @Test
    fun `a failure is booked against its transport`() {
        val f = Failures().with(overTcp = true, Failure(now, net)).with(overTcp = false, Failure(now - 5, net))
        assertTrue(f.tcp == Failure(now, net) && f.udp == Failure(now - 5, net))
        assertTrue(f.with(overTcp = true, null).tcp == null)
    }
}
