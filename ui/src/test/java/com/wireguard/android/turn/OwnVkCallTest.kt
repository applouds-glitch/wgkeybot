/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.turn

import org.junit.Assert.assertEquals
import org.junit.Test

class OwnVkCallTest {
    @Test
    fun `a call native started or kept`() {
        assertEquals(
            OwnVkCall.Result.Ok("https://vk.com/call/join/NewCallHash_123", "0a1b2c3d4e5f6071", created = true),
            OwnVkCall.parse("""{"status":"ok","link":"https://vk.com/call/join/NewCallHash_123","user":"0a1b2c3d4e5f6071","created":true}"""),
        )
        assertEquals(
            OwnVkCall.Result.Ok("https://vk.ru/call/join/OldCallHash", "u", created = false),
            OwnVkCall.parse("""{"status":"ok","link":"https://vk.ru/call/join/OldCallHash","user":"u"}"""),
        )
    }

    @Test
    fun `a refusal keeps native's reason for the start to meet`() {
        assertEquals(
            OwnVkCall.Result.Failed("vk_account_banned", "own call calls.start: VK API error_code=18"),
            OwnVkCall.parse("""{"status":"error","message":"own call calls.start: VK API error_code=18","reason":"vk_account_banned"}"""),
        )
        assertEquals(
            OwnVkCall.Result.Failed(null, "own call calls.start: VK API error_code=15: Access denied"),
            OwnVkCall.parse("""{"status":"error","message":"own call calls.start: VK API error_code=15: Access denied"}"""),
        )
    }

    @Test
    fun `nothing usable is a failure, never a call`() {
        assertEquals(OwnVkCall.Result.Failed(null, "no answer"), OwnVkCall.parse(null))
        assertEquals(OwnVkCall.Result.Failed(null, "unreadable answer"), OwnVkCall.parse("{"))
        // "ok" without a link that names a call
        assertEquals(OwnVkCall.Result.Failed(null, null), OwnVkCall.parse("""{"status":"ok","link":"https://vk.com/"}"""))
        assertEquals(OwnVkCall.Result.Failed(null, null), OwnVkCall.parse("""{"status":"ok"}"""))
    }
}
