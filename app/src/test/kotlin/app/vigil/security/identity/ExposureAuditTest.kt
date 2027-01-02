package app.vigil.security.identity

import app.vigil.security.identity.ExposureAudit.Clue
import org.junit.Assert.*
import org.junit.Test

class ExposureAuditTest {
    @Test fun detectsCombinationsWithoutRepeatingInput() {
        val found = ExposureAudit.detect("I work at Example. With my son, flying to Accra. My birthday is Friday. Contact me at test@example.org")
        assertTrue(Clue.CONTACT in found)
        val advice = ExposureAudit.priorities(found)
        assertEquals(3,advice.size)
        assertFalse(advice.toString().contains("test@example.org"))
        assertTrue(ExposureAudit.detect("Our office opens Monday.").isEmpty())
        assertTrue(ExposureAudit.priorities(setOf(Clue.WORK)).isEmpty())
    }
}
