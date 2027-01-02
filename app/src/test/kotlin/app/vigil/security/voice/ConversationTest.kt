package app.vigil.security.voice

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConversationTest {
    private fun run(vararg events: TalkEvent): Pair<TalkState, List<TalkAction?>> {
        var s = TalkState()
        val done = events.map { e -> Conversation.step(s, e).also { s = it.first }.second }
        return s to done
    }

    @Test fun greetsListensAnswersAndListensAgain() {
        val (s, a) = run(TalkEvent.Start("Hi", true), TalkEvent.Spoken, TalkEvent.Heard("what is phishing"), TalkEvent.Answered("It is"), TalkEvent.Spoken)
        assertEquals(listOf(TalkAction.Say("Hi"), TalkAction.Listen, TalkAction.Ask("what is phishing"), TalkAction.Say("It is"), TalkAction.Listen), a)
        assertEquals(Phase.LISTENING, s.phase)
    }

    @Test fun neverListensWhileSpeakingOrThinking() {
        assertEquals(null, run(TalkEvent.Start("Hi", true), TalkEvent.Heard("its own voice")).second.last())
        assertEquals(null, run(TalkEvent.Start("Hi", true), TalkEvent.Spoken, TalkEvent.Heard("q"), TalkEvent.Spoken).second.last())
    }

    @Test fun greetingOnOpenDoesNotOpenTheMicrophone() {
        val (s, a) = run(TalkEvent.Start("Hi", false), TalkEvent.Spoken)
        assertEquals(TalkAction.End, a.last())
        assertEquals(Phase.IDLE, s.phase)
    }

    @Test fun silenceStopAndGoodbyeEnd() {
        assertEquals(TalkAction.End, run(TalkEvent.Start("Hi", true), TalkEvent.Spoken, TalkEvent.Silence).second.last())
        assertEquals(TalkAction.End, run(TalkEvent.Start("Hi", true), TalkEvent.Stop).second.last())
        val (_, a) = run(TalkEvent.Start("Hi", true), TalkEvent.Spoken, TalkEvent.Heard("Goodbye, ShieldLark"), TalkEvent.Spoken)
        assertEquals(listOf(TalkAction.Say("Goodbye."), TalkAction.End), a.takeLast(2))
        assertEquals(null, run(TalkEvent.Start("Hi", true), TalkEvent.Stop, TalkEvent.Answered("late")).second.last())
    }

    @Test fun stopWordsAreWholeUtterances() {
        listOf("stop", "Stop.", "bye", "That's all, thanks", "adiós", "Para, por favor", "hasta luego").forEach { assertTrue(it, Conversation.isGoodbye(it)) }
        listOf("how do I stop spam calls", "para que sirve esto", "what is a bus stop scam", "").forEach { assertFalse(it, Conversation.isGoodbye(it)) }
    }

    @Test fun aLongConversationEnds() {
        var s = TalkState(Phase.THINKING, true, Conversation.MAX_QUESTIONS)
        s = Conversation.step(s, TalkEvent.Answered("x")).first
        assertEquals(TalkAction.End, Conversation.step(s, TalkEvent.Spoken).second)
    }

    @Test fun greetingNamesOnlyWhatIsRunningAndNeverSaysSafe() {
        val g = greeting(9, "Sam", listOf("Call screening"), listOf("SMS screening", "VPN / DNS Guard", "App check", "Protection watch"), 0, 1)
        assertEquals("Good morning, Sam.", g.first())
        assertEquals("On now: Call screening.", g[1])
        assertEquals("Not fully on: SMS screening, VPN / DNS Guard, App check.", g[2])
        assertFalse(g.joinToString(" ").contains(Regex("(?i)safe|protected")))
        assertTrue(greeting(20, "", emptyList(), emptyList(), 0, 0).contains("None of your main protections is fully on."))
        assertEquals(listOf("Good evening.", "I could not check your protections just now."), greeting(20, "", null, null, 0, 0))
    }

    @Test fun codesPasswordsNumbersAndAddressesAreNotReadAloud() {
        val said = speakable("Your code is 482913. Password: hunter2! Card 4111 1111 1111 1111, call +1 (877) 382-4357, see https://x.test/a?b=1 or a@b.com.")
        listOf("482913", "hunter2", "4111", "4357", "x.test", "a@b.com").forEach { assertFalse("$it in $said", said.contains(it)) }
        assertFalse(speakable("The PIN you sent, 2024, is weak").contains("2024"))
        assertEquals("Updated in 2026. You lost $500 or 30 minutes.", speakable("Updated in 2026.\nYou lost $500 or 30 minutes."))
        assertTrue(speakable("A sentence. ".repeat(100)).endsWith("The rest is on your screen."))
    }

    @Test fun otherPeoplesWordsStayOnTheScreen() {
        listOf("Event log · 1/1", "Attack stories", "ShieldLark local checks", "Vault", "Subscriptions", "Message, links and payment", "Something new")
            .forEach { assertEquals(it, Voicing.SCREEN, voicing(it, quoted = false, smallTalk = false)) }
        assertEquals(Voicing.SCREEN, voicing("On-device AI", quoted = true, smallTalk = false))
        assertEquals(Voicing.ANSWER, voicing("ShieldLark knowledge", quoted = false, smallTalk = false))
        assertEquals(Voicing.STATUS, voicing("24-hour briefing", quoted = false, smallTalk = false))
    }

    @Test fun greetsOncePerAppOpen() {
        val g = GreetGate(1000)
        assertTrue(g.take()); assertFalse(g.take())
        g.hidden(0); g.shown(500); assertFalse(g.take())
        g.hidden(600); g.shown(1700); assertTrue(g.take())
        g.closed(); assertTrue(g.take())
    }

    @Test fun quietPhoneIsNotSpokenTo() {
        assertTrue(mayGreetAloud(false, true, false, 5, false, false))
        assertFalse(mayGreetAloud(true, true, false, 5, false, false))
        assertFalse(mayGreetAloud(false, false, false, 5, false, false))
        assertFalse(mayGreetAloud(false, true, true, 5, false, false))
        assertFalse(mayGreetAloud(false, true, false, 0, false, false))
    }
}
