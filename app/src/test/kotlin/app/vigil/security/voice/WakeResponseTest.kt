package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

class WakeResponseTest {
    @Test fun unmatchedWakeAudioDoesNotStartAnUnrelatedTopic() {
        for (s in listOf("Emill","my mail","random fragments")) {
            assertEquals("",WakePhrase.afterDetection(s,emptySet(),true))
            assertEquals(s,WakePhrase.afterDetection(s,emptySet(),false))
        }
        for (s in listOf("stop","check mail","help","open settings","what time is it"))
            assertEquals(s,WakePhrase.afterDetection(s,emptySet(),true))
        assertEquals("my mail",WakePhrase.afterDetection("Hey Vigil my mail",emptySet(),true))
    }
    @Test fun differentTranscriptsDoNotInventQuestions() {
        for (s in listOf("Evangel", "Hey, Vice")) {
            assertEquals("", WakePhrase.afterDetection(s,emptySet(),true))
            assertEquals(s, WakePhrase.afterDetection(s,emptySet(),false))
            assertNull(WakePhrase.called(s))
        }
        assertEquals("check my mail",WakePhrase.called("Hey, Videl check my mail")?.rest)
        assertNull(WakePhrase.called("Hey Videl went home"))
        assertEquals("what is an evangel",WakePhrase.afterDetection("what is an evangel",emptySet(),true))
    }
    @Test fun repeatDuringListeningDoesNotBecomeSilenceOrAQuery() {
        val parts = TurnAssembler()
        parts.start(100)
        parts.partial("hey", 300)
        val raw = "Hey Vigil"
        assertTrue(parts.wakeOnly(raw, WakePhrase.match(raw)!!.rest, 900))
        assertTrue(parts.quiet)
        assertEquals("",parts.caption)
        assertEquals(TurnAssembler.Verdict.Keep,parts.tick(1400))
        val listening = Conversation.step(TalkState(), TalkEvent.Called).first
        val (speaking, action) = Conversation.step(listening, TalkEvent.Resume("I'm here."))
        assertTrue(action is TalkAction.Say)
        assertEquals(Phase.LISTENING, Conversation.step(speaking, TalkEvent.Spoken).first.phase)
    }

    @Test fun neverDropAQuestion() {
        val p = TurnAssembler()
        p.start(100)
        val raw = "Hey Vigil, check my alerts"
        val rest = WakePhrase.match(raw)!!.rest
        assertFalse(p.wakeOnly(raw, rest, 400))
        p.segment(rest,400)
        assertFalse(p.wakeOnly("Hey Vigil","",500))
        assertEquals("check my alerts",p.done())
        assertFalse(p.wakeOnly("","",600))
    }

    @Test fun confirmedWordsSurvivePreviousEmptyCalls() {
        CallGuard.somebody()
        try {
            CallGuard.nobody(100)
            CallGuard.nobody(200)
            assertTrue(CallGuard.needsConfirmation(true,false,300))
            assertFalse(CallGuard.needsConfirmation(true,true,300))
            assertTrue(CallGuard.needsConfirmation(false,false,300))
        } finally { CallGuard.somebody() }
    }

    @Test fun splitGreetingOnlyAfterPause() {
        for (text in listOf("Hey real yell", "Hey every jail", "Hey every Yale.")) {
            assertEquals("", WakePhrase.called(text)?.rest)
            assertEquals("", WakePhrase.match(text)?.rest)
            assertFalse(WakePhrase.partialCall(text, emptySet()))
            assertTrue(WakePhrase.called("$text in town") == null)
            assertTrue(WakePhrase.match("$text in town") == null)
            assertTrue(WakePhrase.called("$text check my phone") == null)
        }
    }

    @Test fun softFirstWordsBeforeAnyQuiet() {
        val w = WakeSound()
        val low = ShortArray(1600) { if (it % 2 == 0) 30 else -30 }
        w.next(low)
        assertTrue(w.loud)
        repeat(30) { w.next(ShortArray(1600)) }
        assertFalse(w.loud)
        assertTrue(w.next(ShortArray(1600)).isEmpty())
    }
}
