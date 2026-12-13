/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnSeekingAppsTest {
    private val sber = "ru.sberbankmobile"
    private val gosuslugi = "ru.rostel"
    private val max = "ru.oneme.app"
    private val browser = "com.yandex.browser"
    private val mail = "ru.mail.mailapp"
    private val telegram = "org.telegram.messenger"

    @Test
    fun `adds the listed preset apps and keeps the rest of the selection`() {
        val outcome = VpnSeekingApps.addTo(
            listed = listOf(telegram, sber, max, gosuslugi),
            selected = listOf(telegram),
        )
        assertEquals(listOf(sber, max, gosuslugi), outcome.added)
        assertEquals(setOf(telegram, sber, max, gosuslugi), outcome.selection)
        assertEquals(0, outcome.alreadySelected)
        assertEquals(VpnSeekingApps.Result.ADDED, outcome.result)
    }

    @Test
    fun `an app already selected is kept and not counted as added`() {
        val outcome = VpnSeekingApps.addTo(listed = listOf(sber, gosuslugi), selected = listOf(sber))
        assertEquals(listOf(gosuslugi), outcome.added)
        assertEquals(setOf(sber, gosuslugi), outcome.selection)
        assertEquals(1, outcome.alreadySelected)
        assertEquals(VpnSeekingApps.Result.ADDED, outcome.result)
    }

    @Test
    fun `all of them selected already`() {
        val outcome = VpnSeekingApps.addTo(listed = listOf(sber, max), selected = listOf(max, sber))
        assertTrue(outcome.added.isEmpty())
        assertEquals(setOf(sber, max), outcome.selection)
        assertEquals(VpnSeekingApps.Result.ALREADY_SELECTED, outcome.result)
    }

    @Test
    fun `none installed leaves the selection as it was`() {
        val outcome = VpnSeekingApps.addTo(listed = listOf(telegram), selected = listOf(telegram))
        assertTrue(outcome.added.isEmpty())
        assertEquals(setOf(telegram), outcome.selection)
        assertEquals(VpnSeekingApps.Result.NONE_INSTALLED, outcome.result)
    }

    /** Matching is by the screen's list only: a selected package it does not list stays. */
    @Test
    fun `an app the screen does not list is ignored`() {
        val outcome = VpnSeekingApps.addTo(listed = listOf(telegram), selected = listOf(sber))
        assertTrue(outcome.added.isEmpty())
        assertEquals(setOf(sber), outcome.selection)
        assertEquals(VpnSeekingApps.Result.NONE_INSTALLED, outcome.result)
    }

    @Test
    fun `exact package names only`() {
        val outcome = VpnSeekingApps.addTo(
            listed = listOf("ru.sberbankmobile.beta", "RU.SBERBANKMOBILE", "ru.sberbank"),
            selected = emptyList(),
        )
        assertTrue(outcome.added.isEmpty())
    }

    @Test
    fun `browsers and mail are listed but not selected`() {
        assertTrue(VpnSeekingApps.APPS.any { it.packageName == browser })
        assertTrue(VpnSeekingApps.APPS.any { it.packageName == mail })
        assertFalse(browser in VpnSeekingApps.PRESELECTED)
        assertFalse(mail in VpnSeekingApps.PRESELECTED)
        val outcome = VpnSeekingApps.addTo(listed = listOf(browser, mail, sber), selected = emptyList())
        assertEquals(listOf(sber), outcome.added)
        // A browser the user ticked by hand stays ticked.
        val kept = VpnSeekingApps.addTo(listed = listOf(browser, sber), selected = listOf(browser))
        assertEquals(setOf(browser, sber), kept.selection)
    }

    @Test
    fun `every other category is selected`() {
        for (category in VpnSeekingApps.Category.entries) {
            assertEquals(category.name, category != VpnSeekingApps.Category.BROWSERS_MAIL, category.byDefault)
        }
        val expected = VpnSeekingApps.APPS.filter { it.category.byDefault }.map { it.packageName }.toSet()
        assertEquals(expected, VpnSeekingApps.PRESELECTED)
    }

    @Test
    fun `the list holds package names, each once`() {
        val name = Regex("""[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+""")
        val packages = VpnSeekingApps.APPS.map { it.packageName }
        for (pkg in packages) assertTrue(pkg, name.matches(pkg))
        assertEquals(packages.size, packages.toSet().size)
    }

    @Test
    fun `the wizard's bypass tab starts from the installed preset apps`() {
        val installed = listOf(telegram, sber, browser, mail, max, gosuslugi)
        val start = VpnSeekingApps.wizardStart(excluded = true, listed = installed)
        assertEquals(setOf(sber, max, gosuslugi), start)
        // One rule with the button: a tap on an empty selection gives the same.
        assertEquals(VpnSeekingApps.addTo(installed, emptyList()).selection, start)
    }

    @Test
    fun `the wizard's include tab starts empty`() {
        assertTrue(VpnSeekingApps.wizardStart(excluded = false, listed = listOf(sber, max)).isEmpty())
    }

    @Test
    fun `the wizard leaves browsers and mail out`() {
        val start = VpnSeekingApps.wizardStart(excluded = true, listed = listOf(browser, mail))
        assertTrue(start.isEmpty())
    }

    /** The old wizard list's names that no store knows are not in the new one. */
    @Test
    fun `none of the old list's unknown names`() {
        val unknown = listOf(
            "com.tinkoff.itinkoff", "ru.tbank.mobile", "ru.vtb24.mobileandroid", "ru.gosuslugi.app",
            "ru.mos.parking",
        )
        assertTrue(VpnSeekingApps.wizardStart(excluded = true, listed = unknown).isEmpty())
        assertFalse(VpnSeekingApps.APPS.any { it.packageName in unknown })
    }

    /** The old list's apps put back on 2026-12-12 under names checked against a store. */
    @Test
    fun `the old list's verified apps are back and selected`() {
        val categoryOf = VpnSeekingApps.APPS.associate { it.packageName to it.category }
        val operators = listOf("ru.beeline.services", "ru.tele2.mytele2")
        val local = listOf("ru.hh.android", "ru.cian.main", "ru.rzd.pass", "ru.mosparking.appnew")
        for (pkg in operators) assertEquals(pkg, VpnSeekingApps.Category.OPERATORS, categoryOf[pkg])
        for (pkg in local) assertEquals(pkg, VpnSeekingApps.Category.LOCAL_SERVICES, categoryOf[pkg])
        assertEquals((operators + local).toSet(), VpnSeekingApps.wizardStart(excluded = true, listed = operators + local))
    }

    /** Excluded, the app's own config refresh would go around the tunnel it is for. */
    @Test
    fun `the app itself is never in it`() {
        assertFalse(VpnSeekingApps.APPS.any { it.packageName.startsWith("com.wgkeybot.") })
    }
}
