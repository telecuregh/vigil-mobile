package app.vigil.security.screening

import app.vigil.security.core.Severity
import org.junit.Assert.*
import org.junit.Test

class NameAndSpamDetectorTest {

    @Test
    fun `IRS sender name is flagged`() {
        val v = NameAndSpamDetector.assessName("IRS")
        assertTrue(v.isLikelyScamName || v.impersonates != null)
        assertTrue(v.score >= 0.4f)
    }

    @Test
    fun `PayPal Support style name is flagged`() {
        val v = NameAndSpamDetector.assessName("PayPal Support")
        assertEquals("PAYPAL", v.impersonates)
        assertTrue(v.score >= 0.4f)
    }

    @Test
    fun `Amazon delivery style is flagged`() {
        val v = NameAndSpamDetector.assessName("Amazon Security")
        assertNotNull(v.impersonates)
        assertTrue(v.reasons.any { it.contains("brand", ignoreCase = true) || it.contains("Amazon", ignoreCase = true) || it.contains("impersonat", ignoreCase = true) || it.contains("claims") })
    }

    @Test
    fun `ordinary personal name is not scam`() {
        val v = NameAndSpamDetector.assessName("Sarah Johnson")
        assertFalse(v.isLikelyScamName)
        assertNull(v.impersonates)
        assertTrue(v.score < 0.3f)
    }

    @Test
    fun `blank name is info`() {
        val v = NameAndSpamDetector.assessName("")
        assertEquals(Severity.INFO, v.severity)
        assertEquals(0f, v.score, 0.001f)
    }

    @Test
    fun `bank name with verify wording is high risk`() {
        val v = NameAndSpamDetector.assessName("Chase Verify")
        assertTrue(v.score >= 0.5f)
        assertTrue(v.isLikelyScamName)
    }
}
