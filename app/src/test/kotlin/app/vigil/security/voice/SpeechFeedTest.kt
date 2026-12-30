package app.vigil.security.voice

import app.vigil.security.ai.Hello
import app.vigil.security.ai.OwnPrompt
import app.vigil.security.ai.SpokenPrompt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.sin

class SpeechFeedTest {
    @Test fun aSentenceIsSaidOnlyWhenItIsFinished() {
        val s = SentenceStream()
        assertEquals(emptyList<String>(), s.update("Ouch. "))
        assertEquals(listOf("Ouch."), s.update("Ouch. Those st"))
        assertEquals(emptyList<String>(), s.update("Ouch. Those sting for a day."))
        assertEquals(listOf("Those sting for a day.", "Then it's a story"), s.finish("Ouch. Those sting for a day. Then it's a story"))
        assertEquals(emptyList<String>(), s.finish("Ouch. Those sting for a day. Then it's a story"))
    }

    @Test fun shortFormsDoNotEndASentence() {
        assertEquals(listOf("Ask Dr. Smith at 5 p.m. today.", "Okay?"), SentenceStream.split("Ask Dr. Smith at 5 p.m. today. Okay?"))
        assertEquals(listOf("It is 3.5 percent.", "Fine."), SentenceStream.split("It is 3.5 percent. Fine."))
    }

    @Test fun aReplyThatStartsOverAfterALookupRepeatsNothing() {
        val s = SentenceStream()
        s.finish("Hold on.")
        assertEquals(listOf("It's a scam."), s.finish("It's a scam. Hold on."))
    }

    @Test fun theFeedWaitsForMoreAndEnds() {
        val f = SpeechFeed()
        f.add("one"); f.putBack("zero")
        assertEquals("zero", f.take()); assertEquals("one", f.take())
        Thread { Thread.sleep(60); f.add("two"); f.close(); f.add("late") }.start()
        assertEquals("two", f.take()); assertEquals(null, f.take())
        assertEquals(null, SpeechFeed().take { false })
    }

    @Test fun theVoiceStartsBeforeTheAnswerIsWhole() {
        val thinking = TalkState(Phase.THINKING, true, 1)
        val (s, a) = Conversation.step(thinking, TalkEvent.Begun)
        assertEquals(Phase.SPEAKING, s.phase); assertEquals(null, a); assertTrue(s.listenAfter)
        assertEquals(null, Conversation.step(TalkState(Phase.LISTENING), TalkEvent.Begun).second)
        val (c, listen) = Conversation.step(TalkState(), TalkEvent.Called)
        assertEquals(Phase.LISTENING, c.phase); assertEquals(TalkAction.Listen, listen)
    }

    @Test fun aWholeSentenceIsAnsweredSoonAndHalfOfOneIsNot() {
        fun after(text: String, ms: Long) = TurnAssembler().run { start(0); speechBegan(100); speechEnded(1_000); segment(text, 1_500); tick(1_000 + ms) }
        assertEquals(TurnAssembler.Verdict.Turn("what do you think"), after("what do you think", 1_300))
        assertEquals(TurnAssembler.Verdict.Keep, after("I was there and", 3_000))
        assertEquals(TurnAssembler.Verdict.Turn("I was there and"), after("I was there and", 3_500))
        assertEquals(TurnAssembler.Verdict.Keep, after("I want to um", 2_500))
    }

    @Test fun guideNumbersAreNotReadOut() = assertEquals("Call the bank. Then lock it.", speakable("Call the bank [1]. Then lock it [1, 2]."))

    @Test fun theOrbFollowsTheVoiceAndRests() {
        VoiceLevel.set(.8f, 1_000)
        assertEquals(.8f, VoiceLevel.now(1_000), .001f)
        assertTrue(VoiceLevel.now(1_160) < .31f)
        assertTrue(VoiceLevel.now(3_000) < .001f)
        assertEquals(0f, VoiceLevel.ofSound(FloatArray(100), 0, 100), 0f)
        assertTrue(VoiceLevel.ofSound(FloatArray(800) { .2f * sin(it * .3f) }, 0, 800) > .5f)
        assertEquals(0f, VoiceLevel.ofSound(FloatArray(10), 5, 5), 0f)
    }

    @Test fun silenceIsNotPassedOnAndTheStartOfTheWordsIs() {
        val w = WakeSound()
        val still = ShortArray(1600); val voice = ShortArray(1600) { (3000 * sin(it * .2)).toInt().toShort() }
        repeat(13) { w.next(still) }
        repeat(20) { assertTrue(w.next(still).isEmpty()) }
        assertEquals(6, w.next(voice).size)
        assertEquals(1, w.next(voice).size)
        assertTrue(w.next(ShortArray(1600) { Short.MIN_VALUE }).all { p -> p.all { it in -1f..1f } })
    }

    @Test fun questionsWithOneRightAnswerAreAnsweredExactly() {
        for (q in listOf("who won the 2010 world cup?", "what's the capital of Ghana", "hey Vigil, who was Ghana's first president", "how many states in the US", "do you know who wrote Romeo and Juliet"))
            assertTrue(q, SpokenPrompt.factual(q))
        for (q in listOf("what's up", "what do you think", "what should I do about my job", "tell me a joke", "how are you", "I bombed that interview", "who made you"))
            assertFalse(q, SpokenPrompt.factual(q))
    }

    @Test fun greetingsChangeAndTheSpokenPromptFitsWhoIsTalking() {
        val said = (1..20).map { Hello.next("Ana", 9) { 0 } }
        assertTrue(said.zipWithNext().all { (a, b) -> a != b })
        val mine = SpokenPrompt.system("Samuel", true)
        assertTrue("Samuel, who made you" in mine)
        val other = SpokenPrompt.system("", false)
        assertFalse("who made you" in other); assertTrue("Samuel Amoah Danquah" in other); assertFalse(" his " in other)
        assertFalse("Cite source" in SpokenPrompt.own(OwnPrompt.STANDARD, 4000))
        assertTrue("always rhyme" in SpokenPrompt.own("always rhyme", 4000))
    }
}
