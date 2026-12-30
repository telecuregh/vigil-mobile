package app.vigil.security.deepfakeshield

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.PI
import kotlin.math.sin

class MelSpectrogramTest {
    private val sr = 16000
    private fun tone(hz: Double, seconds: Double) = FloatArray((sr * seconds).toInt()) { sin(2 * PI * hz * it / sr).toFloat() * 0.5f }

    @Test fun frameCountFollowsWindowAndHop() {
        val m = MelSpectrogram.compute(tone(440.0, 1.0), sr, 512, 400, 160, 40)
        assertEquals(1 + (sr - 400) / 160, m.size)
        assertEquals(40, m[0].size)
    }

    @Test fun lowAndHighTonesLandInDifferentMelBands() {
        fun peak(hz: Double) = MelSpectrogram.compute(tone(hz, 0.5), sr, 512, 400, 160, 40)[10].let { f -> f.indices.maxByOrNull { f[it] }!! }
        assertTrue(peak(300.0) < peak(1000.0))
        assertTrue(peak(1000.0) < peak(5000.0))
    }

    @Test fun silenceIsVeryLowAndFinite() {
        val m = MelSpectrogram.compute(FloatArray(sr), sr, 512, 400, 160, 40)
        assertTrue(m.all { f -> f.all { it.isFinite() && it < -20f } })
    }

    @Test fun tooShortInputGivesNoFrames() {
        assertEquals(0, MelSpectrogram.compute(FloatArray(100), sr, 512, 400, 160, 40).size)
    }

    @Test fun filtersAreNonNegativeAndEachCoversSomething() {
        val fb = MelSpectrogram.filterbank(sr, 512, 40, 0.0, 8000.0)
        assertEquals(40, fb.size)
        assertTrue(fb.all { row -> row.all { it >= 0f } && row.any { it > 0f } })
    }
}
