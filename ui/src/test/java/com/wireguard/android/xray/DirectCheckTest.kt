/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.DirectCheck.Verdict
import org.junit.Assert.assertEquals
import org.junit.Test

class DirectCheckTest {

    @Test
    fun `only a VK answer with Google silent is a whitelist-only network`() {
        assertEquals(Verdict.WHITELIST, DirectCheck.verdictOf(google = "timeout", domestic = "ok"))
        assertEquals(Verdict.WHITELIST, DirectCheck.verdictOf(google = "http 302", domestic = "ok"))
        assertEquals(Verdict.SERVER, DirectCheck.verdictOf(google = "ok", domestic = "ok"))
        assertEquals(Verdict.SERVER, DirectCheck.verdictOf(google = "ok", domestic = "timeout"))
        assertEquals(Verdict.OFFLINE, DirectCheck.verdictOf(google = "timeout", domestic = "UnknownHostException"))
    }

    @Test
    fun `Google counts only on 204, the VK host on any HTTP answer`() {
        val google = { code: Int -> code == 204 }
        val domestic = { code: Int -> code in 100..599 }
        assertEquals("ok", DirectCheck.classOf(204, google))
        // A captive portal or an operator's stub page answers 200 or 302 in Google's name.
        assertEquals("http 200", DirectCheck.classOf(200, google))
        assertEquals("http 302", DirectCheck.classOf(302, google))
        assertEquals("ok", DirectCheck.classOf(404, domestic))
        assertEquals("ok", DirectCheck.classOf(302, domestic))
    }
}
