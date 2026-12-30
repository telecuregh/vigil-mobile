package app.vigil.security.honeypot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TripLimiterTest {
    @Test fun oneAlertAMinutePerCaller() {
        val l = TripLimiter()
        assertTrue(l.allow(10_100, 0))
        assertFalse(l.allow(10_100, 59_999))
        assertTrue(l.allow(10_200, 1_000))
        assertTrue(l.allow(10_100, 60_000))
    }

    @Test fun manyCallersCannotFloodThePhone() {
        val l = TripLimiter()
        assertEquals(10, (0 until 500).count { l.allow(10_000 + it, it.toLong()) })
        assertTrue(l.allow(20_000, 700_000))
    }
}
