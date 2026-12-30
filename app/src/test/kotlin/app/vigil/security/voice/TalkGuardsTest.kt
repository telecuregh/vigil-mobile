package app.vigil.security.voice

import org.junit.Assert.*
import org.junit.Test

/** Vigil said "Hey", stopped, and began again: it stopped for its own voice and answered noises. These keep that from coming back. */
class TalkGuardsTest {
    private val reply = "Your phone looks fine. Three apps were checked today and nothing risky was found."

    @Test fun vigilDoesNotStopForItself() {
        for (own in listOf("your phone looks fine", "three apps were checked", "phone looks find", "nothing risky was", "looks", "", "found today")) assertFalse(own, TalkOver.stops(own, reply, 3_000))
        // Half understood at the beginning of a reply, before its own voice is taken out properly.
        assertFalse(TalkOver.stops("your foam books vine", reply, 400))
    }

    @Test fun followUpOrBackground() {
        for (noise in listOf("blue chair","train station","got it","oh okay","uh huh","piano piano","bus stop"))
            assertFalse(noise,TalkOver.stops(noise,reply,2000))
        assertFalse(TalkOver.stops("why",reply,2000,false))
        assertTrue(TalkOver.stops("why",reply,2000,true))
        assertFalse(TalkOver.stops("why","Here is why that happened",2000,true))
        assertTrue(TalkOver.stops("stop",reply,100,false))
        assertTrue(TalkOver.stops("what about my email",reply,1500,false))
    }

    @Test fun quotedSpeechAndCorrectionsCanContinue() {
        for (lead in listOf("No I meant","The text says it says","She told me what about")) {
            val a=TurnAssembler()
            a.start(0)
            a.segment(lead,100)
            assertEquals(TurnAssembler.Verdict.Keep,a.tick(1750))
            a.segment("tomorrow",1800)
            assertEquals(TurnAssembler.Verdict.Turn("$lead tomorrow"),a.tick(3150))
        }
    }

    @Test fun aPersonStopsIt() {
        for (p in listOf("stop", "wait", "vigil stop", "no no", "hold on")) assertTrue(p, TalkOver.stops(p, reply, 200))
        for (p in listOf("what about my email", "open the camera instead", "can you call mum")) assertTrue(p, TalkOver.stops(p, reply, 2_000))
        // Its own word is no order.
        assertFalse(TalkOver.stops("stop", "Press stop to end the scan.", 2_000))
    }

    @Test fun theEndOfItsOwnSentenceIsNoAnswer() {
        val said = "Hey Samuel, what's up?"
        val t = OwnTail(said, 10_000)
        assertTrue(t.drop("what's", 10_300)); assertTrue(t.drop("what's up", 10_600)); t.over()
        assertFalse(t.drop("what's up with my email", 12_000))
        // The person answers at once.
        assertFalse(OwnTail(said, 10_000).drop("check my messages", 10_400))
        assertFalse(OwnTail("Shall I open it, yes or no?", 10_000).drop("yes", 10_400))
        // Begins like the tail and goes on as a question: all of it counts.
        val more = OwnTail(said, 10_000); assertTrue(more.drop("what's", 10_300)); assertFalse(more.drop("what's the weather today", 10_900))
        // Later the same words are the person's.
        assertFalse(OwnTail(said, 10_000).drop("what's up", 11_500))
    }

    @Test fun afterEmptyCallsMoreProofIsWanted() {
        CallGuard.somebody()
        assertFalse(CallGuard.careful(0)); CallGuard.nobody(1_000); assertFalse(CallGuard.careful(2_000))
        CallGuard.nobody(20_000); assertTrue(CallGuard.careful(21_000))
        assertFalse(CallGuard.careful(20_000 + 6 * 60_000L))
        CallGuard.nobody(500_000); CallGuard.nobody(510_000); assertTrue(CallGuard.careful(511_000))
        CallGuard.somebody(); assertFalse(CallGuard.careful(512_000))
    }

    @Test fun theLastOfItsVoiceIsStillTakenOutAfterItEnded() {
        PlayedSound.begin(24_000); PlayedSound.add(FloatArray(24_000) { 0.3f }, 0, 24_000); PlayedSound.heard(12_000, 1_000_000_000L)
        val out = FloatArray(256)
        PlayedSound.end(rang = true); assertTrue(PlayedSound.at(1_000_000_000L, out)); assertFalse(PlayedSound.playing)
        assertFalse(PlayedSound.at(4_000_000_000L, out))   // long over
        PlayedSound.end(); assertFalse(PlayedSound.at(1_000_000_000L, out))   // stopped: nothing left in the air
    }
}
