package app.vigil.security.voice

import app.vigil.security.agent.Request
import app.vigil.security.agent.Understand
import app.vigil.security.ml.ScamJudge
import org.junit.Assert.*
import org.junit.Test

class AwayTalkTest {
    @Test fun readsWhatWasAskedFor() {
        for (s in listOf("Your alerts", "Your briefing")) assertTrue(s, readable(s, quoted = true, hasSpoken = true))
        assertTrue(readable("Message, links and payment", quoted = false, hasSpoken = false))
        assertFalse(readable("Vault", quoted = false, hasSpoken = false))
        assertFalse("a task says its own words", readable("Assistant", quoted = true, hasSpoken = true))
    }

    @Test fun seesTheScreen() {
        for (s in listOf("what's on my screen", "what do you see", "can you see my screen", "tell me what is on my screen", "read my screen", "what am I looking at"))
            assertEquals(s, Request.ReadPage, Understand.parse(s)?.singleOrNull())
    }

    @Test fun headerFactsStayOutsideTheFence() {
        val p = ScamJudge.prompt("Pay now", "email", false, "abcd1234", facts = listOf("The mail server says the sender's address is forged."))
        assertTrue(p.indexOf("address is forged") in 1 until p.indexOf("abcd1234"))
        assertFalse("Checked by the app" in ScamJudge.prompt("Pay now", "email", false, "abcd1234"))
    }
}
