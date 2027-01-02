package app.vigil.security.ui

import org.junit.Assert.*
import org.junit.Test

class ActivityWindowTest {
    @Test fun rollingHoursExcludeFutureAndExpiredRecords() {
        val now = 1800000000000L
        val day = ActivityWindow(now)
        assertFalse(day.add(now + 1, true))
        assertFalse(day.add(now - 86_400_000, true))
        assertTrue(day.add(now - 86_399_999, true))
        assertTrue(day.add(now - 3_600_000, false))
        assertTrue(day.add(now - 3_599_999, true))
        assertTrue(day.add(now, false))
        assertEquals(1, day.counts.first())
        assertEquals(1, day.counts[22])
        assertEquals(2, day.counts.last())
        assertEquals(2, day.warnings.sum())
        assertEquals(4, day.counts.sum())
    }
}
