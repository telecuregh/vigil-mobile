package app.vigil.security.voice.neural

import app.vigil.security.voice.OwnTurn
import org.junit.Assert.*
import org.junit.Test

/** Only the person's words count, and their turn ends when they stop. The models themselves are measured in docs/RELEASE-2.23.0.md. */
class OwnVoiceTest {
    private val block = 0.016f
    private fun sound(level: Float) = FloatArray(256) { if (it % 2 == 0) level else -level }
    private fun OwnTurn.hear(seconds: Float, level: Float, like: Float?) { var next = 0.25f; var t = 0f
        while (t < seconds) { block(sound(level), block); t += block; if (like != null && t >= next) { next += 0.25f; look(like) } } }

    @Test fun wordsOfTheTelevisionAreLeftOut() {
        val t = OwnTurn()
        t.hear(3f, 0.02f, 0.05f); t.hear(3f, 0.1f, 0.6f); t.hear(3f, 0.02f, 0.05f)
        val said = t.words(arrayOf(" and", " now", " the", " news", " what", " ti", "me", " is", " it", " wea", "ther"), floatArrayOf(0.6f, 1f, 1.4f, 1.8f, 4f, 4.4f, 4.6f, 5f, 5.4f, 8f, 8.3f))
        assertEquals("what time is it", said)
        assertFalse(t.somebodyElse)
    }

    @Test fun theTurnEndsWhenThePersonStops() {
        val t = OwnTurn()
        t.hear(2f, 0.1f, 0.6f); assertTrue(t.loud)
        // What is left of a television after the filter.
        t.hear(0.5f, 0.0015f, 0.05f); assertFalse(t.loud)
    }

    @Test fun aSentenceOfSomebodyElseIsDroppedAndAShortYesIsNot() {
        val other = OwnTurn(); other.hear(2.5f, 0.1f, 0.3f); assertTrue(other.somebodyElse)
        val yes = OwnTurn(); yes.hear(0.6f, 0.1f, null); assertFalse(yes.somebodyElse); assertEquals("yes", yes.words(arrayOf(" yes"), floatArrayOf(0.3f)))
        other.restart(); assertFalse(other.somebodyElse); assertEquals(-1f, other.best)
    }

    @Test fun theVoiceIsKeptAsItWasLearned() {
        val m = VoiceMark(OwnTurn.unit(FloatArray(512) { (it % 7) - 3f }), FloatArray(VoiceMark.SAMPLE) { kotlin.math.sin(it / 9f) * 0.4f }, 23.5f)
        val b = VoiceMark.of(m.bytes())!!
        assertEquals(1f, OwnTurn.likeness(m.pattern, b.pattern), 1e-4f); assertEquals(23.5f, b.gain, 0f); assertEquals(m.sample[1234], b.sample[1234], 1e-3f)
        assertNull(VoiceMark.of(ByteArray(5))); assertNull(VoiceMark.of(ByteArray(4000)))
        val w = OwnVoice.wave(b.sample); assertEquals(44 + 2 * VoiceMark.SAMPLE, w.size); assertEquals("RIFF", String(w, 0, 4))
        assertEquals(106_867_347L, OwnVoice.FILES.sumOf { it.bytes })
    }

    @Test fun theLoudestPartIsFound() {
        val x = FloatArray(1000) { if (it in 600 until 700) 1f else 0.01f }
        assertTrue(OwnTurn.loudest(x, 100).all { it == 1f }); assertEquals(100, OwnTurn.loudest(FloatArray(20), 100).size)
    }
}
