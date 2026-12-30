package app.vigil.security.deepfake

import app.vigil.security.core.Severity
import app.vigil.security.ml.TextVerdict
import org.junit.Assert.*
import org.junit.Test

class CallWordsTest {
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
