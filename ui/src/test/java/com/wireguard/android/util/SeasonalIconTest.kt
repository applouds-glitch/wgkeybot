package com.wireguard.android.util

import com.wireguard.android.util.SeasonalIcon.Icon
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.LocalDate

class SeasonalIconTest {
    @Test fun newYearIconFromMidDecemberToTheOldNewYear() {
        assertEquals(Icon.STANDARD, SeasonalIcon.on(LocalDate.of(2026, 12, 14)))
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.on(LocalDate.of(2026, 12, 15)))
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.on(LocalDate.of(2026, 12, 31)))
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.on(LocalDate.of(2027, 1, 1)))
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.on(LocalDate.of(2027, 1, 14)))
        assertEquals(Icon.STANDARD, SeasonalIcon.on(LocalDate.of(2027, 1, 15)))
    }

    @Test fun standardIconForTheRestOfTheYear() {
        // Every day of a year outside the season, and the season is the same
        // every year: it must come back without a new release.
        var day = LocalDate.of(2027, 1, 15)
        while (day < LocalDate.of(2027, 12, 15)) {
            assertEquals(day.toString(), Icon.STANDARD, SeasonalIcon.on(day))
            day = day.plusDays(1)
        }
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.on(LocalDate.of(2027, 12, 15)))
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.on(LocalDate.of(2028, 1, 14)))
    }

    @Test fun debugOverrideReadsItsOwnLineOnly() {
        assertEquals(Icon.NEW_YEAR, SeasonalIcon.override(listOf("streams=10", "icon=newyear")))
        assertEquals(Icon.STANDARD, SeasonalIcon.override(listOf(" icon = standard ")))
        assertNull(SeasonalIcon.override(listOf("streams=10", "api=mirror")))
        assertNull(SeasonalIcon.override(listOf("icon=santa", "icon")))
        assertNull(SeasonalIcon.override(emptyList()))
    }
}
