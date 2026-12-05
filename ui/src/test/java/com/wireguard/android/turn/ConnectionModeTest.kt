/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.turn

import com.wireguard.android.turn.ConnectionMode.Mode
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionModeTest {
    private val wrapKey = "4c".repeat(32)
    private fun config(peerType: String, wrapKey: String = this.wrapKey, peer: String = "192.0.2.10:56000") =
        TurnSettings(enabled = true, peer = peer, peerType = peerType, wrapKey = wrapKey)

    @Test
    fun `an SRTP config has no compatible mode`() {
        // The compatible mode is proxy_v2, and an SRTP server speaks nothing else.
        assertFalse(ConnectionMode.isOffered(Mode.COMPATIBLE, config("srtp")))
    }

    @Test
    fun `every other peer type keeps the compatible mode`() {
        for (peerType in listOf("proxy_v2", "proxy_v1", "wireguard")) {
            assertTrue(peerType, ConnectionMode.isOffered(Mode.COMPATIBLE, config(peerType)))
        }
    }

    @Test
    fun `the DNS mode needs a wireguard config with its WRAP key and server`() {
        // What the bot issues: peer type wireguard, a WRAP key, IPPort.
        assertTrue(ConnectionMode.isOffered(Mode.DNS, config("wireguard")))
        // The gate speaks to the server as a relay does for raw WireGuard over
        // WRAP; a DTLS or SRTP server would not understand it.
        for (peerType in listOf("proxy_v2", "proxy_v1", "srtp")) {
            assertFalse(peerType, ConnectionMode.isOffered(Mode.DNS, config(peerType)))
        }
        assertFalse(ConnectionMode.isOffered(Mode.DNS, config("wireguard", wrapKey = "")))
        assertFalse(ConnectionMode.isOffered(Mode.DNS, config("wireguard", peer = "")))
    }

    @Test
    fun `the standard mode is always there`() {
        for (peerType in listOf("proxy_v2", "proxy_v1", "wireguard", "srtp")) {
            assertTrue(peerType, ConnectionMode.isOffered(Mode.STANDARD, config(peerType)))
        }
    }

    @Test
    fun `an unknown config keeps every choice`() {
        // Before the tunnels load, or with no TURN config at all: as before.
        for (mode in Mode.entries) assertTrue(mode.name, ConnectionMode.isOffered(mode, null))
    }

    @Test
    fun `the stored values read back`() {
        for (mode in Mode.entries) assertTrue(Mode.fromPref(mode.pref) == mode)
        assertTrue(Mode.fromPref("reserve") == null)
        assertTrue(Mode.fromPref(null) == null)
    }
}
