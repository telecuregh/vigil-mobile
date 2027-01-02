package app.vigil.security.deepfake

import org.junit.Assert.*
import org.junit.Test

class VoiceLevelMeterTest {
    @Test fun measuresOnlyNewSamplesAndNeverExposesPcm() {
        val meter = VoiceLevelMeter()
        val samples = ShortArray(3200) { if (it < 1600) 0 else Short.MIN_VALUE }
        assertNull(meter.feed(samples, 0, 1599))
        val first = meter.feed(samples, 1599, 1)
        assertEquals(listOf(0f), first)
        assertEquals(listOf(0f, 1f), meter.feed(samples, 1600, 1600))
        assertEquals(listOf(0f), first)
        assertNull(meter.feed(samples, samples.size, 0))
        repeat(30) { meter.feed(samples, 0, 3200) }
        assertEquals(56, meter.feed(samples, 0, 3200)?.size)
    }
}
