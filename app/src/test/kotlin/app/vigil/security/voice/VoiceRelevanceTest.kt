package app.vigil.security.voice

import app.vigil.security.ai.MemoryRules
import app.vigil.security.ai.Remembered
import org.junit.Assert.*
import org.junit.Test

class VoiceRelevanceTest {
    @Test fun chatterDoesNotInterrupt() {
        val answer = "You have a message to review."
        for (s in listOf("the train is coming","football on the television","thanks for watching","she took a taxi"))
            assertFalse(s, TalkOver.stops(s,answer,3200))
        for (s in listOf("did I click it","what about the text yesterday","stop","I meant my email"))
            assertTrue(s,TalkOver.stops(s,answer,3200))
    }

    @Test fun ignoredVoiceCannotBecomeTheNextCommand() {
        val t = TurnAssembler()
        t.start(10)
        t.partial("open my mail",100)
        t.discardPartial()
        assertTrue(t.quiet)
        assertEquals(TurnAssembler.Verdict.Keep,t.tick(9000))
        t.segment("check a message",10000)
        t.partial("call someone",10500)
        t.discardPartial()
        assertEquals("check a message",t.done())
    }

    @Test fun noAnswerToFillerOrMediaTail() {
        for (s in listOf("uh um","...","thanks for watching","hmm")) assertTrue(SpokenContext.noise(s))
        for (s in listOf("um check my mail","no","yes","stop","why")) assertFalse(SpokenContext.noise(s))
    }

    @Test fun newTopicVersusFollowUp() {
        val old = "I found one email. Should I explain it?"
        for (s in listOf("what about that one","yes","did I click it","why")) assertTrue(SpokenContext.follows(s,old))
        for (s in listOf("who is the president","how do I cook rice","check my subscriptions","what is gravity","new question about it"))
            assertFalse(s,SpokenContext.follows(s,old))
        assertFalse(SpokenContext.fresh(9,10,11))
        assertFalse(SpokenContext.fresh(11,10,300012))
        assertTrue(SpokenContext.fresh(11,10,12))
    }

    @Test fun aSingleCommonWordDoesNotRecallAnUnrelatedPersonalStory() {
        val saved = listOf(Remembered(1,"The football match was in Kumasi",20))
        assertTrue(MemoryRules.relevantForSpeech(saved,"What is the population of Kumasi?").isEmpty())
        assertEquals(saved, MemoryRules.relevantForSpeech(saved,"Which football match was in Kumasi?"))
    }

    @Test fun echoWithYesInTheMiddleIsStillEcho() {
        val tail = OwnTail("Answer yes or no.",10)
        assertTrue(tail.drop("answer yes or no",100))
        assertFalse(OwnTail("Answer yes or no.",10).drop("yes",100))
    }
}
