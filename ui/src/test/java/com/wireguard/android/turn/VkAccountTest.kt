/* SPDX-License-Identifier: Apache-2.0 */

package com.wireguard.android.turn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
}
