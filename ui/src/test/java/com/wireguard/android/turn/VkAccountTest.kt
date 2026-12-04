/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.turn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VkAccountTest {
    @Test
    fun `the session is the site's remixsid and the login host's p`() {
        assertEquals(
            "remixsid=1_abc; p=xyz",
            VkAccount.cookieHeaderFrom(
                siteCookies = listOf("remixlang=0; remixsid=1_abc; remixstid=9", null),
                loginCookies = listOf("remixsid=1_abc; p=xyz; h=1", null),
            ),
        )
    }

    @Test
    fun `nothing until both are there`() {
        assertNull(VkAccount.cookieHeaderFrom(listOf("remixlang=0"), listOf("p=xyz")))
        assertNull(VkAccount.cookieHeaderFrom(listOf("remixsid=1_abc"), listOf("remixsid=1_abc")))
        assertNull(VkAccount.cookieHeaderFrom(listOf(null, null), listOf(null, null)))
    }

    @Test
    fun `vk_ru is preferred and vk_com stands in during VK's move`() {
        assertEquals(
            "remixsid=ru; p=pru",
            VkAccount.cookieHeaderFrom(listOf("remixsid=ru", "remixsid=com"), listOf("p=pru", "p=pcom")),
        )
        assertEquals(
            "remixsid=com; p=pcom",
            VkAccount.cookieHeaderFrom(listOf(null, "remixsid=com"), listOf("", "p=pcom")),
        )
    }

    @Test
    fun `a cookie being deleted or a name that only starts the same does not count`() {
        assertNull(VkAccount.cookieHeaderFrom(listOf("remixsid=DELETED"), listOf("p=xyz")))
        assertNull(VkAccount.cookieHeaderFrom(listOf("remixsid="), listOf("p=xyz")))
        assertNull(VkAccount.cookieHeaderFrom(listOf("remixsid=1_abc"), listOf("pp=xyz; px=1")))
    }

    @Test
    fun `a sign-in is named without the cookies in the name`() {
        val tag = VkAccount.signInTag("remixsid=1_abc; p=xyz")
        assertEquals(16, tag.length)
        assertTrue(tag.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(tag, VkAccount.signInTag("remixsid=1_abc; p=xyz"))
        assertNotEquals(tag, VkAccount.signInTag("remixsid=1_abc; p=xyz2"))
        assertFalse(tag.contains("abc") || tag.contains("xyz"))
    }

    // 2026-12-03: WebView 158 gave one process its UA without "Mobile" and the
    // next one with it; the one kept stays until WebView or the system update.
    @Test
    fun `a kept WebView User-Agent is read again only after an update`() {
        val reduced = "Mozilla/5.0 (Linux; Android 10; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.0.0 Mobile Safari/537.36"
        assertFalse(VkAccount.userAgentStale(reduced, 158, "BP2A.250605.031"))
        assertFalse(VkAccount.userAgentStale(reduced, null, null))
        assertTrue(VkAccount.userAgentStale(reduced, 159, "BP2A.250605.031"))

        val full = "Mozilla/5.0 (Linux; Android 16; Pixel 6a Build/BP2A.250605.031; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/158.0.7710.12 Mobile Safari/537.36"
        assertFalse(VkAccount.userAgentStale(full, 158, "BP2A.250605.031"))
        assertTrue(VkAccount.userAgentStale(full, 158, "BP3A.251005.004"))
        assertFalse(VkAccount.userAgentStale(full, 158, null))

        assertTrue(VkAccount.userAgentStale("Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0", 158, null))
    }
}
