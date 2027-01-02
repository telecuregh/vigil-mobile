package app.vigil.security.deepfake

import app.vigil.security.core.Severity
import app.vigil.security.ml.TextVerdict
import org.junit.Assert.*
import org.junit.Test

class CallWordsTest {
    @Test fun ordinaryFamilyNeedsAreNotFinancialDemands() {
        listOf("need 15 minutes", "bring 12 sandwiches", "send 20 photos", "send me the garage code",
            "give me the Wi-Fi password", "tell me the code for the garage", "never wire 500").forEach { assertNull(it, FamilyPressure.reason("Mom I am in hospital $it")) }
        listOf("wire 500", "send $500", "send 500 dollars", "transfer 250").forEach {
            assertEquals(FamilyPressure.MONEY, FamilyPressure.reason("Mom I am in hospital $it"))
        }
        assertEquals(FamilyPressure.CODE, FamilyPressure.reason("Dad new number read me the verification code"))
    }

    @Test fun silenceAndShortSegmentsDoNotClaimThatSpeechWasChecked() {
        val c = CallWords { v(false) }
        val status = SpeechCoverage(0)
        c.add("hello")
        assertEquals(0, c.analyses)
        status.received(2_000)
        assertTrue(status.status(3_000).contains("Waiting"))
        c.add(twenty)
        assertEquals(1, c.analyses)
        assertEquals(SpeechCoverage.SILENCE, status.status(32_000, checked = true))
        status.received(40_000)
        val broken = CallWords { error("unavailable") }
        val failed = runCatching { broken.add(twenty) }.isFailure
        assertEquals(0, broken.analyses)
        assertEquals(SpeechCoverage.FAILURE, status.status(41_000, failed = failed))
        status.warning = "verify first"
        assertEquals("verify first", status.display(status.status(42_000, checked = true)))
        assertTrue(status.display(status.status(80_000)).startsWith("verify first"))
    }

    private fun v(bad: Boolean, id: String = "wording") = if (bad) TextVerdict(0.9f, Severity.HIGH, emptyList(), emptyList(), "", evidence = listOf("why"), proofIds = listOf(id))
        else TextVerdict(0.1f, Severity.INFO, emptyList(), emptyList(), "")
    private val twenty = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty"

    @Test fun wordingMustSoundLikeAScamTwice() {
        val c = CallWords { v(true) }
        assertNull("too few words", c.add("hello there"))
        assertNull(c.add(twenty)); assertEquals("why", c.add("press one now"))
    }
    @Test fun oneOddMomentIsForgiven() { var n = 0; val c = CallWords { v(++n == 1) }; repeat(6) { assertNull(c.add(twenty)) } }
    @Test fun aGiftCardDemandCountsAtOnce() { assertEquals("why", CallWords { v(true, "giftpay") }.add(twenty)) }
    @Test fun onlyTheLastWordsAreKept() { var longest = 0; val c = CallWords { longest = maxOf(longest, it.split(" ").size); v(false) }; repeat(20) { c.add(twenty) }; assertEquals(CallWords.KEEP, longest); assertEquals(400, c.heard) }
}
