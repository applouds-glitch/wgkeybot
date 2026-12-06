/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import java.time.LocalDate
import java.time.Month

/**
 * Which launcher icon the calendar asks for. Pure: [LauncherIcon] applies it.
 *
 * The New Year icon is shown from 15 December to 14 January, both days
 * included, by the device's own date: from the week the trees go up to the
 * Old New Year. One release carries both icons and changes them itself, so the
 * icon also goes back in January on a phone nobody updates.
 */
object SeasonalIcon {
    enum class Icon { STANDARD, NEW_YEAR }

    const val FIRST_DAY_IN_DECEMBER = 15
    const val LAST_DAY_IN_JANUARY = 14

    fun on(date: LocalDate): Icon = when {
        date.month == Month.DECEMBER && date.dayOfMonth >= FIRST_DAY_IN_DECEMBER -> Icon.NEW_YEAR
        date.month == Month.JANUARY && date.dayOfMonth <= LAST_DAY_IN_JANUARY -> Icon.NEW_YEAR
        else -> Icon.STANDARD
    }

    /**
     * The `icon=` line of a debug build's `files/ab.txt` (see
     * [com.wireguard.android.turn.BenchOverrides]): `newyear` or `standard`
     * shows that icon whatever the date, to look at it on a phone out of season.
     * Anything else, or no such line, leaves the calendar in charge.
     */
    fun override(lines: List<String>): Icon? {
        val value = lines.firstNotNullOfOrNull { line ->
            val parts = line.split('=', limit = 2)
            if (parts.size == 2 && parts[0].trim() == "icon") parts[1].trim() else null
        }
        return when (value) {
            "newyear" -> Icon.NEW_YEAR
            "standard" -> Icon.STANDARD
            else -> null
        }
    }
}
