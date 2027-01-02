package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

class WakePhraseTest {
    @Test fun accentsAndMishearings() {
        for (s in listOf("hey village", "hey Vijay", "okay ShieldLark", "hi vigil", "ShieldLark open maps", "a vigil", "um hey vigil", "so I said hey vigil", "hey vijel", "hey fijil", "hello ShieldLark open my email"))
            assertNotNull(s, WakePhrase.match(s))
        assertEquals("open my email", WakePhrase.match("okay so hey Vigil, open my email")?.rest)
        assertEquals("what time is it", WakePhrase.match("ShieldLark what time is it")?.rest)
    }

    @Test fun ordinaryTalkDoesNotWakeIt() {
        for (s in listOf("hey what's up", "they went to the village", "he is visual", "I live in a village", "hey big guy", "hello there", "okay google", "hey siri", "we held a candle light vigil last night for him", "hey Bill", "hey girl", "hi will", ""))
            assertNull(s, WakePhrase.match(s))
    }

    @Test fun ownWayOfSayingIt() {
        val taught = setOf(WakePhrase.teachable("Hey, V. Joe!")!!)
        assertEquals("open chrome", WakePhrase.match("hey v joe open chrome", taught)?.rest)
        assertNull(WakePhrase.match("then hey v joe", taught))
        for (s in listOf("hi", "hello", "thank you", "this is a much longer sentence than that")) assertNull(s, WakePhrase.teachable(s))
    }

    @Test fun neverDeafForLong() {
        val p = RestartPolicy()
        repeat(20) { assertTrue(p.quiet(100) <= RestartPolicy.MAX_QUIET_MS) }
    }
}
