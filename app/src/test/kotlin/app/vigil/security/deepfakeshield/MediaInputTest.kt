package app.vigil.security.deepfakeshield

import app.vigil.security.deepfake.VoiceWindowGate
import org.junit.Assert.*
import org.junit.Test

class MediaInputTest {
    @Test fun realAndFakeLogitsHaveCorrectDirection() {
        assertEquals(0.5f, MediaInput.synthetic(floatArrayOf(1f, 1f), 1.0), 1e-6f)
        assertTrue(MediaInput.synthetic(floatArrayOf(10f, -5f), 1.5206) > 0.99f)
        assertTrue(MediaInput.synthetic(floatArrayOf(-10f, 5f), 1.5206) < 0.01f)
        assertTrue(runCatching { MediaInput.synthetic(floatArrayOf(Float.NaN, 0f), 1.0) }.isFailure)
    }
    @Test fun rejectUnusableAudio() {
        assertNull(MediaInput.speech(FloatArray(64000)))
        assertNull(MediaInput.speech(FloatArray(64000) { 0.2f }))
        assertNull(MediaInput.speech(FloatArray(64000) { Float.NaN }))
        assertNull(MediaInput.speech(FloatArray(15999) { (it % 2).toFloat() }))
        val wave = MediaInput.speech(FloatArray(64000) { (it % 2).toFloat() })!!
        assertEquals(0.0, wave.average(), 1e-6)
        assertEquals(1f, wave[1], 1e-5f)
    }
    @Test fun timingRequiresDistinctCorrelatedMotion() {
        val rng = java.util.Random(7)
        val mouth = DoubleArray(48) { rng.nextDouble() }
        val late = DoubleArray(48) { mouth.getOrNull(it - 3) ?: 0.0 }
        assertEquals(300, MouthTiming.delayMs(mouth, late))
        assertEquals(-300, MouthTiming.delayMs(late, mouth))
        assertEquals(0, MouthTiming.delayMs(mouth, mouth))
        assertNull(MouthTiming.delayMs(mouth, DoubleArray(48)))
        assertNull(MouthTiming.delayMs(DoubleArray(48) { Double.NaN }, late))
    }

    @Test fun repeatedStrongSignalsRequired() {
        val gate = VoiceWindowGate()
        for (gap in listOf(null, 0.89f, Float.NaN)) {
            assertFalse(gate.observe(0.98f))
            assertFalse(gate.observe(0.98f))
            assertFalse(gate.observe(gap))
        }
        assertFalse(gate.observe(0.90f))
        assertFalse(gate.observe(0.95f))
        assertTrue(gate.observe(0.96f))
        assertFalse(gate.observe(0.97f))
    }
}
