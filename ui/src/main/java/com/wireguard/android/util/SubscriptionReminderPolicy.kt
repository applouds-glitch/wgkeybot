/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.temporal.ChronoUnit

/**
 * When to remind that the subscription is about to end: 3 days and 1 day before
 * its last day, at noon by the phone's clock, as on iOS (SubscriptionReminder,
 * 2026-12-19). Days are calendar days, so "tomorrow" is tomorrow whatever the
 * hour the subscription ends at.
 *
 * Only the next reminder is ever scheduled, and what was scheduled is kept as
 * its [Reminder.key]. A moment already behind is skipped — a config imported two
 * days before the end does not remind at once — unless it is the one that was
 * scheduled and its day is not over: the phone was off at noon, or the process
 * started before a late alarm was delivered and would otherwise replace it with
 * the following one.
 */
internal object SubscriptionReminderPolicy {
    private val DAYS_BEFORE = listOf(3, 1)
    private val TIME: LocalTime = LocalTime.NOON

    /** [key] names the reminder across a restart: the day the subscription ends and how far ahead this is. */
    data class Reminder(val daysLeft: Int, val at: Instant, val key: String)

    /** What the API said when it was asked right before showing. */
    sealed interface Check {
        /** The subscription's date as the server has it now. */
        data class Until(val expiresAt: Instant) : Check

        /** The server refused the session: "ends in 3 days" would not be true. */
        data object Refused : Check

        /** No network, no answer in time, or one without a date. */
        data object NoAnswer : Check
    }

    data class Show(val daysLeft: Int, val until: Instant, val confirmed: Boolean)

    /** The next reminder, with [Reminder.at] not after [now] when it is overdue; null when there is none left. */
    fun next(expiresAt: Instant?, now: Instant, zone: ZoneId, scheduledKey: String?): Reminder? {
        if (expiresAt == null || !expiresAt.isAfter(now)) return null
        val lastDay = expiresAt.atZone(zone).toLocalDate()
        val today = now.atZone(zone).toLocalDate()
        return DAYS_BEFORE.firstNotNullOfOrNull { days ->
            val day = lastDay.minusDays(days.toLong())
            val reminder = Reminder(days, ZonedDateTime.of(day, TIME, zone).toInstant(), key(lastDay, days))
            reminder.takeIf { it.at.isAfter(now) || (day == today && it.key == scheduledKey) }
        }
    }

    /**
     * What to show for a [due] reminder. A renewal the app had not heard of moves
     * the date, and then there is nothing to remind of. With no answer the stored
     * date stands, and the text says what to do if it is out of date.
     */
    fun afterCheck(due: Reminder, stored: Instant, check: Check, now: Instant, zone: ZoneId): Show? {
        val until = when (check) {
            is Check.Until -> check.expiresAt
            Check.Refused -> return null
            Check.NoAnswer -> stored
        }
        if (!until.isAfter(now)) return null
        if (key(until.atZone(zone).toLocalDate(), due.daysLeft) != due.key) return null
        return Show(due.daysLeft, until, confirmed = check is Check.Until)
    }

    /**
     * Whether a reminder already in the shade still holds: not once the date has
     * moved past the first reminder, the subscription has ended or is not known.
     */
    fun shownStillHolds(expiresAt: Instant?, now: Instant, zone: ZoneId): Boolean {
        if (expiresAt == null || !expiresAt.isAfter(now)) return false
        val daysLeft = ChronoUnit.DAYS.between(now.atZone(zone).toLocalDate(), expiresAt.atZone(zone).toLocalDate())
        return daysLeft <= DAYS_BEFORE.max()
    }

    private fun key(lastDay: LocalDate, daysLeft: Int) = "$lastDay/$daysLeft"
}
