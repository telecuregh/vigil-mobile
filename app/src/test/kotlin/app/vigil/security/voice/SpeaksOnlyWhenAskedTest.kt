package app.vigil.security.voice

import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test

/** Vigil talked to nobody, and did not answer when it was asked. Both, from the owner on 28 December 2026. */
class SpeaksOnlyWhenAskedTest {
    @Before @After fun clean() = CallGuard.somebody()

    @Test fun theSmallEarAloneDoesNotMakeVigilSpeak() {
        assertTrue("a clear hit without the words", CallGuard.needsConfirmation(true, false, 1_000))
        assertTrue(CallGuard.needsConfirmation(false, false, 1_000))
        assertFalse("the speech model heard it too", CallGuard.needsConfirmation(true, true, 1_000))
    }
    @Test fun callingTwiceIsAnswered() {
        CallGuard.nobody(1_000); CallGuard.doubt(1_000)
        assertFalse(CallGuard.needsConfirmation(true, false, 5_000))
        assertTrue("only a clear hit", CallGuard.needsConfirmation(false, false, 5_000))
        assertTrue("much later is not again", CallGuard.needsConfirmation(true, false, 60_000))
    }
    @Test fun aTelevisionThatKeepsSoundingLikeItIsNotAnswered() {
        CallGuard.nobody(1_000); CallGuard.nobody(4_000); CallGuard.doubt(4_000)
        assertTrue(CallGuard.needsConfirmation(true, false, 6_000))
    }
    @Test fun anUnusualAccentStillCalls() {
        for (t in listOf("hey beautiful", "Hey Virgo", "hey bigger all", "hey fugil")) if (WakePhrase.called(t) == null && t != "hey bigger all") assertTrue(t, WakePhrase.likely(t))
        for (t in listOf("hey guys", "hey mom", "hey what are you doing", "hey", "the village was quiet", "hey there buddy", "hey siri")) assertFalse(t, WakePhrase.likely(t))
        assertTrue(WakePhrase.request("what time is it")); assertFalse(WakePhrase.request("the minister said on Friday"))
    }

    private val answer = "That text looks like a scam. Do not open the link."
    private fun mine(t: String, said: String = answer, screen: Boolean = false, since: Long = 3_000, left: Int = 0) = FollowUp.forVigil(t, said, screen, since, left)

    @Test fun roomTalkAfterAnAnswerIsLeftOut() {
        for (t in listOf("The weather will be cloudy across the north with some rain", "Welcome back to the show everybody", "He told her the dinner was in the oven",
            "And now a word from our sponsors", "I think we should paint the kitchen blue", "Coming up after the break")) assertFalse(t, mine(t))
    }
    @Test fun questionsAfterAnAnswerAreHeard() {
        for (t in listOf("What should I do now?", "Can you block the number", "why", "Open my messages", "tell me more", "Vigil I already opened it", "thank you", "stop", "is it safe to reply", "I already clicked it"))
            assertTrue(t, mine(t))
    }
    @Test fun anAnswerToVigilsOwnQuestionIsHeard() {
        for (t in listOf("My brother", "the second one", "About ten minutes ago")) assertTrue(t, mine(t, "Who sent it to you?"))
        assertFalse("but not half a minute later", mine("My brother is a dentist and lives in Ohio with his kids", "Who sent it to you?", since = 40_000))
    }
    @Test fun onScreenOneStatementIsTakenAndNotEndlessOnes() {
        assertTrue(mine("My bank sent me a text this morning", screen = true))
        assertFalse(mine("My bank sent me a text this morning", screen = true, left = 1))
        assertFalse(mine("My bank sent me a text this morning", screen = true, since = 25_000))
    }

    @Test fun soundWithoutWordsDoesNotHoldTheTurn() {
        val p = TurnAssembler(); p.start(0)
        p.speechBegan(100); p.partial("is this message a scam", 900)
        assertEquals(TurnAssembler.Verdict.Keep, p.segment("Is this message a scam?", 1_200))
        // A fan or music goes on and on. It used to take fifteen seconds and more before Vigil answered.
        var t = 1_300L; var turn: TurnAssembler.Verdict = TurnAssembler.Verdict.Keep
        while (t < 20_000 && turn == TurnAssembler.Verdict.Keep) { p.speechBegan(t); turn = p.tick(t); t += 100 }
        assertEquals(TurnAssembler.Verdict.Turn("Is this message a scam?"), turn)
        assertTrue("answered after $t", t < 5_000)
    }
    @Test fun aLongStoryIsNotCutOff() {
        val p = TurnAssembler(); p.start(0); val words = "so yesterday a man called me and said he was from my bank and asked about a card that I never had".split(' ')
        for (i in words.indices) { val t = 500L + i * 700; p.speechBegan(t); p.partial(words.take(i + 1).joinToString(" "), t); assertEquals(TurnAssembler.Verdict.Keep, p.tick(t + 600)) }
    }

    // ── Second review ────────────────────────────────────────────────

    @Test fun misheardOnceThenCalledAgain() {
        for (t in listOf("Emill", "Evangel", "hey bagel", "Evangel what time is it")) assertTrue(t, WakePhrase.maybe(t))
        for (t in listOf("hey guys", "", "the minister said on Friday that taxes will rise")) assertFalse(t, WakePhrase.maybe(t))
        assertTrue("the hey was swallowed", WakePhrase.likely("Virgil"))
        for (t in listOf("hey good morning", "hey welcome back", "vision", "hey big spender")) assertFalse(t, WakePhrase.likely(t))
        for (t in listOf("no I told you already", "yes we did that", "time for a break")) assertFalse(t, WakePhrase.request(t))
    }
    @Test fun aVigilOnTheNewsIsNobodyCalling() {
        for (t in listOf("A vigil for the victims", "Thousands held a vigil tonight", "held a vigil", "a vigil was held downtown")) { assertNull(t, WakePhrase.match(t)); assertNull(t, WakePhrase.called(t)) }
        assertEquals("", WakePhrase.match("a vigil")?.rest)
        assertEquals("what time is it", WakePhrase.match("a vigil what time is it")?.rest)
        assertFalse(mine("The town held a candlelight vigil")); assertFalse(mine("Every year the vigil draws a crowd"))
        assertTrue(mine("I paid the man already, Vigil"))
    }
    @Test fun answersToAConfirmation() {
        for (q in listOf("Should I send it?", "Call Ama Mensah. Say yes, or tap the button.", "\u00bfLo env\u00edo?"))
            for (t in listOf("yes, send it to Mark instead", "the one from work", "Mark", "s\u00ed, env\u00edalo", "no")) assertTrue("$q $t", mine(t, q))
        assertTrue("thinking it over in front of the screen", mine("My brother in Ohio", "Who sent it to you?", screen = true, since = 22_000))
        assertFalse("say in the middle is no question", mine("Coming up after the break", "Experts say it is a scam."))
        assertFalse(mine("Coming up after the break", "I blocked it. Let me know if you need anything else."))
    }
    @Test fun smallWordsInFrontDoNotHideAQuestion() {
        for (t in listOf("So what should I do now", "Okay and can you block them", "Well, how do I report this", "um is that dangerous", "Block that number", "Delete the message please",
            "When the police call, what should I do?", "I need help with this", "I have another question", "Y qu\u00e9 hago ahora", "Bloquea ese n\u00famero", "\u00bfEs seguro abrirlo?")) assertTrue(t, mine(t))
        assertTrue("about the same thing", mine("The link in that text was from a delivery company"))
    }
    @Test fun talkThatOnlyBeginsLikeAQuestion() {
        for (t in listOf("No, we said Friday would be fine for dinner", "Okay everybody let us get started", "When I was a kid we lived by the sea", "What a beautiful day for a parade",
            "Yes and the crowd is going wild tonight", "Thank you for joining us this evening on the news", "That was the best game anybody has seen in years")) assertFalse(t, mine(t))
    }

    @Test fun aTelevisionDoesNotHoldTheWindowOpen() {
        // The sound begins and ends for ever, and no word of it is taken.
        fun closes(idle: Long): Long {
            val p = TurnAssembler(idleMs = idle); p.start(0); var t = 0L
            while (t < 120_000) { if (t % 2_000 == 0L) p.speechBegan(t); if (t % 2_000 == 1_500L) p.speechEnded(t); if (p.tick(t) == TurnAssembler.Verdict.Idle) return t; t += 100 }
            return t
        }
        assertTrue(closes(15_000) in 15_000L..21_000L)
        assertTrue(closes(30_000) in 30_000L..36_000L)
    }
    @Test fun somebodyWhoBeginsLateIsStillHeard() {
        val p = TurnAssembler(idleMs = 15_000); p.start(0)
        p.speechBegan(14_800); assertFalse(p.lapsed(16_500)); assertEquals(TurnAssembler.Verdict.Keep, p.tick(16_500))
        p.partial("is it", 17_000); assertFalse(p.lapsed(40_000)); assertEquals(17_000L, p.wordsAt)
        // A long sentence is judged by when it began.
        p.segment("is it safe to open the link he sent me", 24_000); assertEquals(17_000L, p.wordsAt)
    }
    @Test fun askingForAMomentGivesAMoment() {
        val p = TurnAssembler(idleMs = 15_000); p.start(0)
        p.segment("give me a moment", 14_000)
        assertFalse(p.lapsed(23_000)); assertEquals(TurnAssembler.Verdict.Keep, p.tick(23_000))
        assertFalse("and still the whole window after it", p.lapsed(28_000))
    }
    @Test fun beingLeftOutOnceGivesTimeToSayItAgain() {
        val p = TurnAssembler(idleMs = 10_000); p.start(0)
        p.again(9_000); assertFalse(p.lapsed(18_000)); assertTrue(p.lapsed(19_500))
    }
}
