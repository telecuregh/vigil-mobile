package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class PhishPolicyTest {
    private val day = 86_400_000L
    private val now = 1_800_000_000_000L

    @Test fun `mobile data only after three days without a list`() {
        assertFalse(PhishPolicy.mobileDue(true, now, now - 3 * day + 1, now - 30 * day))
        assertTrue(PhishPolicy.mobileDue(true, now, now - 3 * day, now - 30 * day))
        assertFalse("switched off", PhishPolicy.mobileDue(false, now, now - 30 * day, now - 30 * day))
        assertFalse("new phone: give Wi-Fi a chance first", PhishPolicy.mobileDue(true, now, 0, now - day))
        assertTrue("never had one", PhishPolicy.mobileDue(true, now, 0, now - 4 * day))
        assertFalse(PhishPolicy.mobileDue(true, now, 0, 0))
        assertTrue("clock was years ahead", PhishPolicy.mobileDue(true, now, now + 900 * day, 0))
    }

    @Test fun `a stale or overfull list may not block sites`() {
        assertTrue(PhishPolicy.canBlock(now, now - 13 * day, 1e-6))
        assertFalse(PhishPolicy.canBlock(now, now - 15 * day, 1e-6)); assertFalse(PhishPolicy.canBlock(now, 0, 1e-6))
        assertFalse(PhishPolicy.canBlock(now, now + 5 * day, 1e-6)); assertFalse(PhishPolicy.canBlock(now, now - day, 1e-3))
        assertEquals(1e-6, PhishPolicy.falseHitRate(500, 1000, 20), 1e-7); assertEquals(1.0, PhishPolicy.falseHitRate(0, 0, 20), 0.0)
        assertEquals("every bit set matches everything", 1.0, PhishPolicy.falseHitRate(8, 8, 20), 0.0)
    }

    @Test fun `a block never reaches above the site or to shared hosting`() {
        assertEquals(listOf("login.evil.example", "evil.example"), PhishPolicy.blockCandidates("Login.Evil.Example."))
        assertEquals(listOf("shop.co.uk"), PhishPolicy.blockCandidates("shop.co.uk"))
        assertEquals(listOf("bad.github.io"), PhishPolicy.blockCandidates("bad.github.io"))
        assertEquals(emptyList<String>(), PhishPolicy.blockCandidates("192.168.1.1")); assertEquals(emptyList<String>(), PhishPolicy.blockCandidates("localhost"))
    }

    @Test fun `says how old the list is`() {
        assertEquals("Not downloaded yet", PhishPolicy.ageText(now, 0)); assertEquals("Updated less than an hour ago", PhishPolicy.ageText(now, now - 1000))
        assertEquals("Updated 1 hour ago", PhishPolicy.ageText(now, now - 3_600_000)); assertEquals("Updated 3 days ago", PhishPolicy.ageText(now, now - 3 * day))
    }
}
