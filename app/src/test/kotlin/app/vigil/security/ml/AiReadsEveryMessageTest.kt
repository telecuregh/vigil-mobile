package app.vigil.security.ml

import org.junit.Assert.*
import org.junit.Test

class AiReadsEveryMessageTest {
    @Test fun realSentencesAreReadable() {
        assertTrue(ScamJudge.readable("Hello dear, I found your profile and would love to know you better"))
        for (s in listOf("ok", "On my way home", "Your code is 482913. It expires in ten minutes.", "")) assertFalse(s, ScamJudge.readable(s))
    }

    /** The AI alone cannot raise an alarm about something shown as from a contact without both quotes in the text. */
    @Test fun proofIsStillNeeded() {
        val text = "This is the IRS. You owe 1,500 dollars, pay today with gift cards."
        val good = ScamJudge.Verdict("scam", "", "This is the IRS", "pay today with gift cards", "")
        assertEquals(ScamJudge.Outcome.ALERT, ScamJudge.decide(good, text, true).outcome)
        assertEquals(ScamJudge.Outcome.CHECK, ScamJudge.decide(good.copy(claim = ""), text, true).outcome)
        assertEquals(ScamJudge.Outcome.NONE, ScamJudge.decide(good.copy(claim = "words not there", ask = "nor these words"), text, false).outcome)
    }
}
