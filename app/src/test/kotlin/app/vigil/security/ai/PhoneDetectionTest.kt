package app.vigil.security.ai

import app.vigil.security.core.*
import org.junit.Assert.*
import org.junit.Test

/** Structural tests only. No message content, contact data or model training. */
class PhoneDetectionTest {
    private val now = 90_000_000L
    private fun event(id: Long, kind: EventKind, age: Long, severity: Severity = Severity.MEDIUM) =
        SecurityEvent(id, now - age, kind, severity, "", "")

    @Test fun allKindsRemainVisibleAndStatusIsNotAThreat() {
        for (k in EventKind.entries) {
            val e = event(1, k, 100)
            val r = PhoneDetection.evaluate(listOf(e), now)
            assertEquals(1, r.count)
            assertEquals(e.isThreat, r.warnings == 1)
            assertEquals(e.isThreat, r.guidance != null)
            assertNull(r.reason)
        }
    }

    @Test fun orderExpiryAndRemovalMatter() {
        val a = event(1, EventKind.CALL, 30_000)
        val b = event(2, EventKind.PERMISSION, 100)
        val seen = PhoneDetection.evaluate(listOf(b,a), now)
        assertEquals(setOf(1L,2L), seen.ids)
        assertNotNull(seen.reason)
        assertNull(PhoneDetection.evaluate(listOf(a), now).reason)
        assertNull(PhoneDetection.evaluate(listOf(a,b.copy(ts=a.ts-1)), now).reason)
        assertNull(PhoneDetection.evaluate(listOf(a,b), now + 600_000).reason)
        assertNull(PhoneDetection.evaluate(listOf(a,b.copy(severity=Severity.INFO)), now).reason)
        assertEquals(0,PhoneDetection.evaluate(listOf(b.copy(ts=now+1)), now).count)
    }

    @Test fun burstNeedsHistoryAndMustExceedBaseline() {
        val recent = (1L..3L).map { event(it, EventKind.NETWORK, it) }
        val old = event(4, EventKind.SYSTEM, 15_000_000, Severity.INFO)
        assertNull(PhoneDetection.evaluate(recent, now).reason)
        assertNotNull(PhoneDetection.evaluate(recent + old, now).reason)
        val frequent = (1L..6L).map { event(it+4, EventKind.NETWORK, 600_000L + it * 150_000) }
        assertNull(PhoneDetection.evaluate(recent + old + frequent, now).reason)
    }
}
