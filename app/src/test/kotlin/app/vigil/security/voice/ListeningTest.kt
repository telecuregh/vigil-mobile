package app.vigil.security.voice

import app.vigil.security.voice.TurnAssembler.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ListeningTest {
    private fun assembler(interrupted: Boolean = false) = TurnAssembler(pauseMs = 3_000, idleMs = 60_000, interrupted = interrupted).apply { start(0) }

    @Test fun shortPausesAreJoinedIntoOneTurn() {
        val t = assembler()
        assertEquals(Verdict.Keep, t.segment("I want you to remind me", 1_000))
        assertEquals(Verdict.Keep, t.tick(3_500))
        t.speechBegan(3_600)
        t.partial("that my sister", 4_000)
        assertEquals(Verdict.Keep, t.tick(8_000))
        assertEquals(Verdict.Keep, t.segment("that my sister visits on Friday", 8_500))
        assertEquals(Verdict.Keep, t.tick(11_000))
        assertEquals(Verdict.Turn("I want you to remind me that my sister visits on Friday"), t.tick(11_600))
    }

    @Test fun goAheadEndsTheTurnAndAloneIsPassedOn() {
        val t = assembler()
        t.segment("what is the capital of Ghana", 1_000)
        assertEquals(Verdict.Turn("what is the capital of Ghana"), t.segment("okay go ahead", 2_000))
        assertEquals(Verdict.Turn("go ahead"), assembler().segment("go ahead", 1_000))
        val u = assembler()
        assertEquals(Verdict.Turn("plan my week"), u.segment("plan my week, that's all", 1_000))
        assertEquals(Verdict.Keep, assembler().segment("should I go ahead", 1_000))
    }

    @Test fun waitDoesNotBecomeAQuestionAndStopAfterInterruptingKeepsListening() {
        assertEquals(Verdict.Keep, assembler().segment("hold on", 1_000))
        assertEquals(Verdict.Keep, assembler(interrupted = true).segment("stop", 1_000))
        assertEquals(Verdict.Turn("stop"), assembler().segment("stop", 1_000))
        assertEquals(Verdict.Turn("goodbye"), assembler().apply { segment("tell me a story", 500) }.segment("goodbye", 1_000))
    }

    @Test fun longQuietEndsAndARecognizerThatStallsDoesNotHoldTheTurn() {
        assertEquals(Verdict.Keep, assembler().tick(59_000))
        assertEquals(Verdict.Idle, assembler().tick(60_000))
        val t = assembler()
        t.partial("hello there friend", 1_000)
        assertEquals(Verdict.Keep, t.tick(10_000))
        assertEquals(Verdict.Turn("hello there friend"), t.tick(16_000))
    }

    @Test fun interruptingGoesBackToListening() {
        var s = TalkState(Phase.SPEAKING, true, 1)
        val (next, action) = Conversation.step(s, TalkEvent.Interrupt)
        assertEquals(Phase.LISTENING, next.phase)
        assertEquals(TalkAction.Listen, action)
        s = Conversation.step(next, TalkEvent.Resume("the rest")).first
        assertEquals(Phase.SPEAKING, s.phase)
        assertEquals(null, Conversation.step(TalkState(), TalkEvent.Interrupt).second)
    }

    @Test fun bargeInNeedsAVoiceWellAboveTheEcho() {
        val d = BargeDetector(headset = false)
        repeat(25) { assertFalse(d.frame(-35.0)) }
        repeat(100) { assertFalse(d.frame(if (it % 2 == 0) -33.0 else -36.0)) }
        repeat(3) { assertFalse(d.frame(-10.0)) }   // a click is too short
        repeat(50) { d.frame(-45.0) }
        assertTrue((1..30).any { d.frame(-12.0) })
    }

    @Test fun vigilsOwnWordsAreNotTakenForThePerson() {
        val reply = "Phishing is a message that pretends to be from a company you trust."
        assertTrue(Echo.isEcho("pretends to be from a company", reply))
        assertTrue(Echo.isEcho("", reply))
        assertFalse(Echo.isEcho("no I meant the other one", reply))
        assertFalse(Echo.isEcho("stop", "Stop and think before you pay."))
        assertEquals("Second one here. Third.", Echo.rest("First one. Second one here. Third.", 20))
        assertEquals("First one.", Echo.upTo("First one. Second one.", 8))
    }
}
