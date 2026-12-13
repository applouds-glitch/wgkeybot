/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.android.xray

import com.wireguard.android.xray.XrayDeviceId.Choice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class XrayDeviceIdTest {
    private val androidId = "0123456789abcdef"

    // SHA-256("wgkeybot/xray/x-hwid/v1:0123456789abcdef"), first 16 hex: computed
    // outside the code under test, so a changed prefix or truncation shows here.
    // Changing it moves every device to a new slot on the panel.
    private val derived = "79c4b93ab5a590aa"

    private val noStored: () -> String? = { fail("the stored id is not read"); null }
    private val noGenerate: () -> String = { fail("no new id is generated"); "" }

    @Test
    fun `the id is derived from ANDROID_ID, pinned`() {
        assertEquals(derived, XrayDeviceId.derive(androidId))
        assertEquals("be8b1722dacaa519", XrayDeviceId.derive("a1b2c3d4e5f60718"))
    }

    @Test
    fun `the derived id keeps the format the panel accepted and is not the raw value`() {
        val id = XrayDeviceId.derive(androidId)!!
        assertEquals(16, id.length)
        assertTrue(id, id.all { it in '0'..'9' || it in 'a'..'f' })
        assertNotEquals(androidId, id)
        // Same device, same id: what survives a reinstall.
        assertEquals(id, XrayDeviceId.derive(androidId))
        // Spaces and case do not make another device.
        assertEquals(id, XrayDeviceId.derive(" 0123456789ABCDEF\n"))
    }

    @Test
    fun `the override comes first`() {
        assertEquals(Choice("dev-01", false), XrayDeviceId.choose("dev-01", androidId, noStored, noGenerate))
        assertEquals(Choice("dev-01", false), XrayDeviceId.choose("dev-01", null, noStored, noGenerate))
    }

    @Test
    fun `ANDROID_ID comes before a stored random id`() {
        // An install of the prototype branch that kept a random id moves to the derived one.
        assertEquals(Choice(derived, false), XrayDeviceId.choose(null, androidId, { "00112233aabbccdd" }, noGenerate))
        assertEquals(Choice(derived, false), XrayDeviceId.choose(null, androidId, noStored, noGenerate))
        assertEquals(Choice(derived, false), XrayDeviceId.choose("", androidId, noStored, noGenerate))
    }

    @Test
    fun `without a usable ANDROID_ID the stored random id is kept`() {
        for (bad in listOf(null, "", "   ", "abc1234", "9774d56d682e549c", "9774D56D682E549C", "0000000000000000")) {
            assertEquals(bad.toString(), Choice("00112233aabbccdd", false),
                XrayDeviceId.choose(null, bad, { "00112233aabbccdd" }, noGenerate))
        }
    }

    @Test
    fun `without either a new random id is generated and must be stored`() {
        assertEquals(Choice("fedcba9876543210", true), XrayDeviceId.choose(null, null, { null }, { "fedcba9876543210" }))
        // An empty stored value is none.
        assertEquals(Choice("fedcba9876543210", true), XrayDeviceId.choose(null, "", { "" }, { "fedcba9876543210" }))
    }

    @Test
    fun `what is no ANDROID_ID`() {
        assertNull(XrayDeviceId.usableAndroidId(null))
        assertNull(XrayDeviceId.usableAndroidId(" \t"))
        assertNull(XrayDeviceId.usableAndroidId("1234567"))
        assertNull(XrayDeviceId.usableAndroidId(XrayDeviceId.BROKEN_ANDROID_ID))
        assertNull(XrayDeviceId.usableAndroidId("ffffffffffffffff"))
        assertNull(XrayDeviceId.derive("9774d56d682e549c"))
        // Before API 26 a value may lack its leading zeros: still a device's own.
        assertEquals("12345678", XrayDeviceId.usableAndroidId("12345678"))
        assertEquals(androidId, XrayDeviceId.usableAndroidId(androidId))
    }

    @Test
    fun `the choice does not print the id`() {
        val text = XrayDeviceId.choose(null, androidId, noStored, noGenerate).toString()
        assertFalse(text, text.contains(derived))
        assertTrue(text, text.contains("<hidden>"))
    }
}
