package app.vigil.security.voice

import kotlin.math.PI
import kotlin.math.sin
import kotlin.math.sqrt

/** 16 kHz mono. One block of latency. Estimate persistent sound per frequency,
 * leaving a gain floor so quiet consonants are never gated away entirely. */
internal class RoomFilter {
    private val hop = EchoCancel.BLOCK
    private val n = hop * 2
    private val fft = Fft(n)
    private val window = FloatArray(n) { sin(PI * (it + .5) / n).toFloat() }
    private val prev = FloatArray(hop)
    private val tail = FloatArray(hop)
    private val real = FloatArray(n)
    private val imag = FloatArray(n)
    private val power = FloatArray(hop+1)
    private val floor = FloatArray(hop+1)
    private val gain = FloatArray(hop+1) { 1f }

    fun reset() {
        prev.fill(0f); tail.fill(0f); real.fill(0f); imag.fill(0f)
        power.fill(0f); floor.fill(0f); gain.fill(1f)
    }

    fun process(samples: FloatArray) {
        require(samples.size == hop)
        for (i in 0 until hop) {
            real[i] = prev[i] * window[i]
            real[i+hop] = samples[i] * window[i+hop]
            prev[i] = samples[i]
        }
        imag.fill(0f)
        fft.run(real, imag, false)
        // A short rolling average follows speech. The floor follows dips quickly
        // but rises slowly so it doesn't learn a vowel as room noise.
        for (i in 0..hop) {
            val p = real[i]*real[i] + imag[i]*imag[i]
            power[i] += .25f * (p - power[i])
            val rate = if (power[i] < floor[i]) .3f else .023f
            floor[i] += rate * (power[i] - floor[i])
            val ratio = floor[i] / (power[i] + 1e-12f)
            val target = sqrt((1f - 1.55f * ratio).coerceIn(.09f, 1f))
            gain[i] += (if (target > gain[i]) .85f else .2f) * (target - gain[i])
            // 31.25 Hz bins. Roll off DC and handling noise below the voice band.
            val scale = gain[i] * when (i) { 0 -> 0f; 1 -> .08f; 2 -> .32f; 3 -> .8f; else -> 1f }
            real[i] *= scale; imag[i] *= scale
            if (i in 1 until hop) { real[n-i] = real[i]; imag[n-i] = -imag[i] }
        }
        fft.run(real, imag, true)
        for (i in 0 until hop) {
            samples[i] = tail[i] + real[i] * window[i]
            tail[i] = real[i+hop] * window[i+hop]
        }
    }
}
