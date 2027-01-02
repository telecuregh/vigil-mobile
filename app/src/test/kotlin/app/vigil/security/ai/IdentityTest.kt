package app.vigil.security.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class IdentityTest {
    @Test fun makerAndModelQuestions() {
        for (q in listOf("are you made by Alibaba Cloud?", "were you created by alibaba", "are you Qwen", "what model are you?", "did Google make you"))
            assertEquals(q, Creator.Ask.WHAT_MODEL, Creator.question(q)?.ask)
        assertEquals(Creator.Ask.WHO_MADE_YOU, Creator.question("who created you?")?.ask)
    }

    @Test fun capabilityQuestions() {
        for (q in listOf("what are your capabilities?", "can I ask about your capabilities", "what can you do", "tell me about yourself"))
            assertTrue(q, Abilities.asked(q))
    }

    @Test fun modelClaimsAreCorrected() {
        val fixed = Creator.correct("I am Qwen, a large language model created by Alibaba Cloud. How can I help?")
        assertEquals("I am ShieldLark, created by ${Creator.NAME}. How can I help?", fixed)
        val other = "Alibaba is a company in China."
        assertEquals(other, Creator.correct(other))
        val doubt = "I am not sure what Google changed."
        assertEquals(doubt, Creator.correct(doubt))
    }
}
