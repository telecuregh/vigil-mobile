package app.vigil.security.voice

import app.vigil.security.agent.Request
import app.vigil.security.agent.Understand
import app.vigil.security.ml.ScamJudge
import org.junit.Assert.*
import org.junit.Test

class AwayTalkTest {
    @Test fun separateVoiceSettings() {
        fun enabled(group: ReadingGroup) = group == ReadingGroup.EMAIL
        assertTrue(automaticReading("Your email inbox", ::enabled))
        assertFalse(automaticReading("Your SMS inbox", ::enabled))
        assertFalse(automaticReading("Your inbox", ::enabled))
        assertFalse(automaticReading("Your alerts", ::enabled))
        assertFalse(automaticReading("Your briefing", ::enabled))
        assertTrue(automaticReading("Your inbox") { true })
        assertFalse(automaticReading("Vault") { true })
        assertTrue(requestedReading("read my SMS", "Your SMS inbox"))
    }
    @Test fun explicitReadIsScoped() {
        assertTrue(requestedReading("Can you read my latest email?", "Your inbox"))
        assertTrue(requestedReading("read my alerts", "Your alerts"))
        assertTrue(requestedReading("tell me about my alerts", "Your alerts"))
        assertTrue(requestedReading("what does my last email say?", "Your inbox"))
        assertFalse(requestedReading("show my emails", "Your inbox"))
        val spoken = speakable("Meeting Friday, code 123456, user@example.org, https://example.org")
        assertTrue("Meeting Friday" in spoken)
        assertFalse("123456" in spoken || "example.org" in spoken)
        assertTrue(requestedReading("Read it aloud", "Your inbox"))
        assertFalse(requestedReading("read it aloud", "Vault"))
        assertFalse(requestedReading("read it aloud", "Assistant"))
        assertTrue(readable("Your inbox", true, true))
    }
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
