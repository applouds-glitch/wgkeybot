/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.fragment.TunnelState
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NotificationPromptPolicyTest {
    private fun offer(
        state: TunnelState = TunnelState.Connected,
        needsPermission: Boolean = true,
        granted: Boolean = false,
        alreadyShown: Boolean = false,
        batteryAskedNow: Boolean = false,
    ) = NotificationPromptPolicy.shouldOffer(state, needsPermission, granted, alreadyShown, batteryAskedNow)

    @Test
    fun `asked once, at a real session`() {
        assertTrue(offer())
        assertFalse(offer(alreadyShown = true))
        TunnelState.entries.filter { it != TunnelState.Connected }.forEach { assertFalse("$it", offer(state = it)) }
    }

    @Test
    fun `not asked where it is granted or not needed`() {
        assertFalse(offer(granted = true))
        assertFalse(offer(needsPermission = false))
    }

    @Test
    fun `not on top of the battery question`() {
        assertFalse(offer(batteryAskedNow = true))
    }
}
