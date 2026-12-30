package app.vigil.security.voice

import kotlin.math.PI
import kotlin.math.sin
import kotlin.math.sqrt
import org.junit.Assert.*
import org.junit.Test
import kotlin.random.Random

class RoomFilterTest {
    private fun tone(i: Int, hz: Int) = sin(2 * PI * hz * i / 16000).toFloat()
    private fun rms(x: FloatArray) = sqrt(x.sumOf { it.toDouble()*it } / x.size)
    @Test fun steadyRumbleAndBroadbandNoiseAreReduced() {
        for (tone in listOf(true, false)) {
            val room = RoomFilter()
            val r = Random(42)
            var before = 0.0
            var after = 0.0
            repeat(260) { n ->
                val x = FloatArray(256) { i -> if (tone) tone(n*256+i,60)*.01f else (r.nextFloat()-.5f)*.01f }
                if (n>=160) before += rms(x)
                room.process(x)
                if (n>=160) after += rms(x)
            }
            assertTrue("residual ${after/before}", after/before < if (tone) .25 else .67)
        }
    }
    @Test fun quietVoiceOnsetIsPreservedAndNoTailLeaksAcrossReset() {
        val room = RoomFilter()
        repeat(160) { n -> room.process(FloatArray(256) { i -> .005f*tone(256*n+i,60) }) }
        val original = FloatArray(256) { i -> .002f*tone(i,500) }
        room.process(original.copyOf())
        val next = FloatArray(256)
        room.process(next)
        val correlation = next.indices.sumOf { next[it].toDouble()*original[it] } / original.sumOf { it.toDouble()*it }
        assertTrue("voice gain $correlation",correlation in .8..1.1)
        room.reset()
        repeat(3) { val silent = FloatArray(256); room.process(silent); assertEquals(0.0,rms(silent),0.0) }
    }
}
