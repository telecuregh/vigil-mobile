package app.vigil.security.deepfakeshield

import app.vigil.security.deepfake.Dsp
import kotlin.math.ln
import kotlin.math.log10
import kotlin.math.pow

/** Log-mel spectrogram, the usual audio input for speech and anti-spoofing models. Pure Kotlin so it can be unit-tested without a phone. */
object MelSpectrogram {
    private fun hzToMel(f: Double) = 2595.0 * log10(1.0 + f / 700.0)
    private fun melToHz(m: Double) = 700.0 * (10.0.pow(m / 2595.0) - 1.0)

    /** Triangular mel filters: [mels] rows of nFft/2+1 weights. */
    fun filterbank(sr: Int, nFft: Int, mels: Int, fmin: Double, fmax: Double): Array<FloatArray> {
        val bins = nFft / 2 + 1
        val lo = hzToMel(fmin); val hi = hzToMel(fmax.coerceAtMost(sr / 2.0))
        val pts = DoubleArray(mels + 2) { melToHz(lo + (hi - lo) * it / (mels + 1)) }
        val binHz = sr.toDouble() / nFft
        return Array(mels) { m ->
            val l = pts[m]; val c = pts[m + 1]; val r = pts[m + 2]
            FloatArray(bins) { b ->
                val f = b * binHz
                when {
                    f <= l || f >= r -> 0f
                    f <= c -> ((f - l) / (c - l)).toFloat()
                    else -> ((r - f) / (r - c)).toFloat()
                }
            }
        }
    }

    /** Natural-log mel power, shape [frames][mels]. [win] samples per frame (Hann), zero-padded to [nFft]. */
    fun compute(pcm: FloatArray, sr: Int, nFft: Int, win: Int, hop: Int, mels: Int, fmin: Double = 0.0, fmax: Double = sr / 2.0): Array<FloatArray> {
        require(nFft >= win && nFft and (nFft - 1) == 0) { "nFft must be a power of two and at least win" }
        if (pcm.size < win) return emptyArray()
        val frames = 1 + (pcm.size - win) / hop
        val fb = filterbank(sr, nFft, mels, fmin, fmax)
        val window = Dsp.hann(win)
        val re = FloatArray(nFft); val im = FloatArray(nFft)
        val bins = nFft / 2 + 1
        return Array(frames) { f ->
            java.util.Arrays.fill(re, 0f); java.util.Arrays.fill(im, 0f)
            val o = f * hop
            for (i in 0 until win) re[i] = pcm[o + i] * window[i]
            Dsp.fft(re, im)
            val power = FloatArray(bins) { re[it] * re[it] + im[it] * im[it] }
            FloatArray(mels) { m ->
                var s = 0f
                val row = fb[m]
                for (b in 0 until bins) if (row[b] != 0f) s += row[b] * power[b]
                ln(maxOf(s, 1e-10f).toDouble()).toFloat()
            }
        }
    }
}
