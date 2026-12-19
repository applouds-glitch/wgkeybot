/*
 * Copyright © 2026.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.util

import com.wireguard.android.util.SubscriptionReminderPolicy.Check
import com.wireguard.android.util.SubscriptionReminderPolicy.Show
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class SubscriptionReminderPolicyTest {
    private val moscow = ZoneId.of("Europe/Moscow")

    /** 22 December, 18:00 in Moscow. */
    private val end = Instant.parse("2026-12-22T15:00:00Z")
    private val noonThreeDays = Instant.parse("2026-12-19T09:00:00Z")
    private val noonOneDay = Instant.parse("2026-12-21T09:00:00Z")

    private fun next(now: String, scheduled: String? = null, expiresAt: Instant? = end, zone: ZoneId = moscow) =
        SubscriptionReminderPolicy.next(expiresAt, Instant.parse(now), zone, scheduled)

    private val threeDays = next("2026-12-01T00:00:00Z")!!
    private val oneDay = next("2026-12-20T00:00:00Z")!!

    @Test
    fun `three days before comes first, then one day before, at noon by the phone`() {
        assertEquals(3, threeDays.daysLeft)
        assertEquals(noonThreeDays, threeDays.at)
        assertEquals(1, oneDay.daysLeft)
        assertEquals(noonOneDay, oneDay.at)
        assertNull(next("2026-12-21T09:00:00Z"))
    }

    /** A config imported on the afternoon of that day must not remind at once. */
    @Test
    fun `a moment already behind is skipped when it was not scheduled`() {
        assertEquals(oneDay, next("2026-12-19T12:00:00Z"))
        assertNull(next("2026-12-21T12:00:00Z"))
    }

    /** The phone was off at noon, or the process started ahead of a late alarm. */
    @Test
    fun `a scheduled reminder stays due until its day is over`() {
        assertEquals(threeDays, next("2026-12-19T12:00:00Z", scheduled = threeDays.key))
        assertEquals(oneDay, next("2026-12-21T20:59:00Z", scheduled = oneDay.key))
        // 00:00 on the 20th in Moscow: "in 3 days" is no longer true.
        assertEquals(oneDay, next("2026-12-19T21:00:00Z", scheduled = threeDays.key))
    }

    /** A renewal moves the date: what was scheduled for the old one is not due. */
    @Test
    fun `a reminder scheduled for another date is not due`() {
        val renewed = Instant.parse("2027-01-22T15:00:00Z")
        val after = next("2026-12-19T12:00:00Z", scheduled = threeDays.key, expiresAt = renewed)!!
        assertEquals(Instant.parse("2027-01-19T09:00:00Z"), after.at)
    }

    @Test
    fun `nothing to remind of without a date or past it`() {
        assertNull(next("2026-12-01T00:00:00Z", expiresAt = null))
        assertNull(next("2026-12-22T15:00:00Z"))
        // The epoch a rejected key leaves behind.
        assertNull(next("2026-12-01T00:00:00Z", expiresAt = Instant.EPOCH))
    }

    /** 15:00 UTC on the 22nd is already the 23rd in Vladivostok. */
    @Test
    fun `days are the phone's calendar days`() {
        val zone = ZoneId.of("Asia/Vladivostok")
        assertEquals(Instant.parse("2026-12-20T02:00:00Z"), next("2026-12-01T00:00:00Z", zone = zone)!!.at)
    }

    private fun afterCheck(check: Check, now: Instant = noonThreeDays) =
        SubscriptionReminderPolicy.afterCheck(threeDays, end, check, now, moscow)

    @Test
    fun `the server's date decides`() {
        assertEquals(Show(3, end, confirmed = true), afterCheck(Check.Until(end)))
        // Another hour of the same day is the same reminder, with the new date in it.
        val sameDay = end.plusSeconds(3600)
        assertEquals(Show(3, sameDay, confirmed = true), afterCheck(Check.Until(sameDay)))
        // Renewed, cut short, and over.
        assertNull(afterCheck(Check.Until(end.plusSeconds(30L * 86_400))))
        assertNull(afterCheck(Check.Until(end.minusSeconds(86_400))))
        assertNull(afterCheck(Check.Until(Instant.EPOCH)))
        assertNull(afterCheck(Check.Refused))
    }

    @Test
    fun `without an answer the stored date stands, unconfirmed`() {
        assertEquals(Show(3, end, confirmed = false), afterCheck(Check.NoAnswer))
    }

    @Test
    fun `a shown reminder goes once the date moved, passed or is unknown`() {
        fun holds(expiresAt: Instant?, now: Instant) = SubscriptionReminderPolicy.shownStillHolds(expiresAt, now, moscow)
        assertTrue(holds(end, noonThreeDays))
        assertTrue(holds(end, Instant.parse("2026-12-20T09:00:00Z")))
        assertFalse(holds(end.plusSeconds(30L * 86_400), noonThreeDays))
        assertFalse(holds(end, end))
        assertFalse(holds(null, noonThreeDays))
    }
}
