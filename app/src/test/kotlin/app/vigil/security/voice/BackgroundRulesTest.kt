package app.vigil.security.voice

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundRulesTest {
    @Test fun wakePhraseAtTheStart() {
        assertEquals("what time is it", WakePhrase.match("Hey Vigil, what time is it")?.rest)
        assertEquals("", WakePhrase.match("hey vigil")?.rest)
        assertEquals("qué hora es", WakePhrase.match("Oye ShieldLark, qué hora es")?.rest)
    }

    @Test fun commonMishearings() {
        listOf("hey virgil", "hay visual", "Hey vigel.", "hey vee jill", "hey vi gil", "heyvigil").forEach { assertNotNull(it, WakePhrase.match(it)) }
    }

    @Test fun otherSpeechIsIgnored() {
        listOf("", "vigil", "what did vigil say", "hey there", "hey victor", "a candlelight vigil", "hey virginia").forEach {
            assertNull(it, WakePhrase.match(it))
        }
    }

    private fun gate(said: String, command: Boolean = false) = LockedGate.classify(said, command)

    @Test fun lockedAnswersHarmlessQuestions() {
        assertEquals(LockedGate.Reply.TIME, gate("What time is it?"))
        assertEquals(LockedGate.Reply.DATE, gate("what's the date today"))
        assertEquals(LockedGate.Reply.HELLO, gate("good morning ShieldLark"))
        assertEquals(LockedGate.Reply.ASK, gate("how far away is the moon"))
        assertEquals(LockedGate.Reply.ASK, gate("what is phishing"))
        assertEquals(LockedGate.Reply.ASK, gate("tell me a joke"))
    }

    @Test fun lockedRefusesPrivateThingsAndActions() {
        listOf("read my messages", "what's in the latest email", "any new notifications", "what do you remember", "what's my name",
            "who called", "open the camera", "call mom", "please send a text to John", "can you delete everything", "turn off wifi",
            "lee mis mensajes", "abre el banco", "que recuerdas", "").forEach { assertEquals(it, LockedGate.Reply.REFUSE, gate(it)) }
        assertEquals(LockedGate.Reply.REFUSE, gate("flashlight", command = true))
    }

    @Test fun restartsBackOffAndGiveUp() {
        val policy = RestartPolicy()
        assertEquals(RestartPolicy.PAUSE_MS, policy.quiet(5_000))
        val fast = (1..12).map { policy.quiet(10) }
        assertTrue(fast.zipWithNext().all { (a, b) -> b >= a })
        assertEquals(RestartPolicy.MAX_QUIET_MS, fast.last())
        val errors = (1..RestartPolicy.MAX_ERRORS).map { policy.error()!! }
        assertTrue(errors.first() >= 1_000 && errors.all { it <= RestartPolicy.MAX_MS })
        assertNull(policy.error())
        policy.heard()
        assertEquals(1_000L, policy.error())
    }
}
