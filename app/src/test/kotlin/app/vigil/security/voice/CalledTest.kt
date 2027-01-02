package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

class CalledTest {
    private fun rest(s: String, taught: Set<String> = emptySet()) = WakePhrase.called(s, taught)?.rest

    @Test fun shieldLarkNeedsAnExplicitCall() {
        assertEquals("check this", rest("Hey ShieldLark, check this"))
        assertEquals("check this", rest("Hey Shield Lark, check this"))
        assertNull(rest("ShieldLark is open"))
        assertNull(rest("a shield lark"))
    }

    @Test fun peopleWithOtherAccentsAreHeard() {
        // As the speech model wrote real clips of "Hey Vigil" in many voices.
        for (s in listOf("hey, vigil", "hey virgil", "hey vico", "hey, vadjo", "heavy joe", "heavy jail", "every jill", "vijo", "he visual", "a vigil", "hey vegum", "hi piccho", "hey the joe", "hey, vido")) assertEquals(s, "", rest(s))
        assertEquals("what is the weather today?", rest("heavy joe, what is the weather today?")); assertEquals("open my email", rest("hey vicha open my email")); assertEquals("can you hear me", rest("vijo can you hear me"))
    }

    @Test fun ordinaryTalkDoesNotCall() {
        for (s in listOf("a voice said, in the", "he was in reverie", "a voice inquired who's there", "they keep a vigil for him every evening", "heavy job market this year", "every show was sold out", "every job is hard", "every joe will tell you", "have joe call me", "happy joel is here",
            "he visited us", "hey bill did you", "hey we will go", "hey besides that", "i have a visa", "here the job is", "a vision of the future", "hey", "", "having joy", "pay five dollars", "hey boys")) assertNull(s, rest(s))
    }

    @Test fun aTaughtVoiceMayBeALetterOff() {
        val t = setOf("empial")
        assertEquals("", rest("empial", t)); assertEquals("", rest("empiel", t)); assertEquals("what time is it", rest("empial what time is it", t))
        assertNull(rest("empire", emptySet())); assertNull("another word goes on after it", rest("empire state building", t))
    }

    @Test fun anInterruptedStartDoesNotMakeVigilDeaf() {
        val m = HashMap<String, String?>(); fun note() = LoadNote("ears", { m[it] }, { k, v -> m[k] = v })
        fun start(crashed: Boolean) = note().also { it.settle("B1") { crashed } }
        start(false).begin("B1")                                   // the app was updated or closed in that second
        assertTrue(start(false).allowed("B1"))
        start(false).begin("B1"); assertTrue("one crash may be chance", start(true).allowed("B1"))
        start(false).begin("B1"); assertFalse(start(true).allowed("B1"))
        assertTrue("a new version tries again", note().also { it.settle("B2") { false } }.allowed("B2"))
        note().again(); assertTrue(start(false).allowed("B1"))
        start(false).apply { begin("B1"); done() }; assertTrue(start(true).allowed("B1"))
    }
}
